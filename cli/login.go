package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/hub"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// The browser's login is OAuth 2.0 with PKCE (RFC 7636, S256) against the hub's Auth, redirecting to the loopback
// (RFC 8252 §7.3).
const (
	loginWait         = 5 * time.Minute
	loginCallbackPath = "/callback"
	callbackQueue     = 8
	maxStdinBytes     = 64 << 10
)

var (
	// The hub's redirect allow list names this port; tests set 0.
	loginPort   = 53682
	openBrowser = openInBrowser
)

// A factor id goes into a URL path only when it is a UUID.
var authUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// The link may stand before or after the flags.
func runLogin(e *env, args []string) error {
	flags := flag.NewFlagSet("login", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	provider := flags.String("provider", "google", "")
	password := flags.Bool("password", false, "")
	email := flags.String("email", "", "")
	link := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		link, args = args[0], args[1:]
	}
	if err := flags.Parse(args); err != nil || flags.NArg() > 1 || (flags.NArg() == 1 && link != "") {
		return errUsage
	}
	if flags.NArg() == 1 {
		link = flags.Arg(0)
	}
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if (*password && given["provider"]) || (!*password && given["email"]) {
		return errUsage
	}
	if *provider != "google" && *provider != "github" {
		return fmt.Errorf("--provider %q is not google or github", *provider)
	}
	// The session would go to the store item of that email, and the next command would replace it with that login's.
	if email := os.Getenv(emailEnv); email != "" {
		return fmt.Errorf("%s is set: this shell logs in as %s, an agent's login, without login; after device-access logout "+
			"the next command %s; to log in as yourself, unset %s and %s", emailEnv, email, agentLogsInAgain, emailEnv, passwordEnv)
	}
	if link != "" {
		parsed, err := hub.ParseLink(link)
		if err != nil {
			return err
		}
		if os.Getenv(hubEnv) != "" && parsed != e.link {
			return fmt.Errorf("%s names %s, which wins over the link given: unset %s to log in to %s", hubEnv, e.link.URL, hubEnv, parsed.URL)
		}
		if err := writeJSON(e.store, linkAccount, parsed.String()); err != nil {
			return err
		}
		e.link = parsed
	}
	if e.link.URL == "" {
		return errNoHub
	}
	c, p := hub.New(e.link), newPrompt(e.out)
	var s hub.Session
	var err error
	if *password {
		s, err = passwordSession(c, *email, p)
	} else {
		s, err = oauthSession(c, e.link.URL, *provider, e.out)
	}
	if err != nil {
		return err
	}
	s, raised, err := secondFactor(c, s, p)
	if err != nil {
		return err
	}
	if err := e.keep(s); err != nil {
		return err
	}
	level := ""
	if raised {
		level = " with the second factor (aal2)"
	}
	e.out.say("logged in to %s as %s%s; device-access status shows your devices", e.link.URL, s.Email, level)
	return nil
}

func passwordSession(c *hub.Client, email string, p *prompt) (hub.Session, error) {
	if email == "" {
		answer, err := p.line("email:")
		if err != nil {
			return hub.Session{}, err
		}
		email = strings.TrimSpace(answer)
	}
	if email == "" {
		return hub.Session{}, errors.New("no email was given")
	}
	question := "password (one line of stdin):"
	if stdinIsTerminal() {
		question = "password (it shows as you type it: pipe it in from a password manager to keep it off the screen):"
	}
	password, err := p.line(question)
	if err != nil {
		return hub.Session{}, err
	}
	if password == "" {
		return hub.Session{}, errors.New("no password was given")
	}
	return c.PasswordLogin(context.Background(), email, password)
}

// An error callback or a refused code does not end the login, so a page or process reaching the loopback cannot.
func oauthSession(c *hub.Client, hubURL, provider string, out *output) (hub.Session, error) {
	verifier, challenge, err := pkcePair()
	if err != nil {
		return hub.Session{}, err
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", loginPort))
	if err != nil {
		return hub.Session{}, fmt.Errorf("cannot listen on 127.0.0.1:%d for the login's redirect (%w); the port is fixed in the hub's redirect URLs: stop what holds it", loginPort, err)
	}
	redirect := "http://" + listener.Addr().String() + loginCallbackPath
	events := make(chan callbackEvent, callbackQueue)
	server := &http.Server{Handler: callbackHandler(events), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer func() {
		// Shutdown lets the answer to the browser finish; Close would cut it.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()
	query := url.Values{
		"provider":              {provider},
		"redirect_to":           {redirect},
		"code_challenge":        {challenge},
		"code_challenge_method": {"s256"},
	}
	authorize := hubURL + "/auth/v1/authorize?" + query.Encode()
	out.say("log in with %s in the browser within %s; if it does not open, open %s", provider, durationText(loginWait), authorize)
	if err := openBrowser(authorize); err != nil {
		out.say("could not open a browser (%v): open the URL above yourself", err)
	}
	deadline := time.After(loginWait)
	for {
		select {
		case event := <-events:
			if event.code == "" {
				out.say("the login came back with an error of the hub's Auth: %s; still waiting for a login (Ctrl-C ends it)", event.err)
				continue
			}
			var raw json.RawMessage
			body := map[string]string{"auth_code": event.code, "code_verifier": verifier}
			err := c.Auth(context.Background(), "", http.MethodPost, "/token?grant_type=pkce", body, &raw)
			if err == nil {
				return hub.DecodeSession(raw)
			}
			out.say("a code that came back to the login was refused: %v; still waiting for a login (Ctrl-C ends it)", err)
		case <-deadline:
			return hub.Session{}, fmt.Errorf("no login came back to %s within %s: run device-access login again", redirect, durationText(loginWait))
		}
	}
}

// pkcePair is a 43-character verifier and its S256 challenge (RFC 7636 §4.1, §4.2).
func pkcePair() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	verifier := wire.B64(raw)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, wire.B64(sum[:]), nil
}

type callbackEvent struct {
	code string
	err  string
}

// No state parameter: a code is worth nothing without this process's verifier (RFC 9700 §2.1).
func callbackHandler(events chan<- callbackEvent) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+loginCallbackPath, func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		var event callbackEvent
		switch {
		case query.Get("code") != "":
			event.code = query.Get("code")
		case query.Get("error") != "" || query.Get("error_description") != "":
			event.err = query.Get("error_description") + " (" + query.Get("error") + ")"
		default:
			http.Error(w, "device-access: this request carries no login code", http.StatusBadRequest)
			return
		}
		select {
		case events <- event:
		default:
			http.Error(w, "device-access: too many requests wait for the login; try again", http.StatusServiceUnavailable)
			return
		}
		if event.code == "" {
			http.Error(w, "device-access: this request carries no login code; the terminal shows its error, and the login keeps waiting", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "device-access: a login code came back; the terminal says how the login ends")
	})
	return mux
}

type authFactor struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	FriendlyName string `json:"friendly_name"`
	FactorType   string `json:"factor_type"`
}

// secondFactor raises a new session to aal2 with a TOTP code when the user has a verified factor; raised says so.
func secondFactor(c *hub.Client, s hub.Session, p *prompt) (hub.Session, bool, error) {
	var user struct {
		Factors []authFactor `json:"factors"`
	}
	if err := c.Auth(context.Background(), s.AccessToken, http.MethodGet, "/user", nil, &user); err != nil {
		return s, false, err
	}
	for _, factor := range user.Factors {
		if factor.FactorType != "totp" || factor.Status != "verified" {
			continue
		}
		code, err := p.line(fmt.Sprintf("type the code your authenticator app shows for %q:", factor.FriendlyName))
		if err != nil {
			return s, false, err
		}
		raised, err := verifyTOTP(c, s.AccessToken, factor.ID, strings.TrimSpace(code))
		if err != nil {
			return s, false, fmt.Errorf("the second factor failed (%w); nothing was kept: run device-access login again", err)
		}
		return raised, true, nil
	}
	return s, false, nil
}

// Auth takes a verify only from the challenge's IP address, so challenge and verify go back to back.
func verifyTOTP(c *hub.Client, token, factorID, code string) (hub.Session, error) {
	if !authUUID.MatchString(factorID) {
		return hub.Session{}, fmt.Errorf("the hub's Auth names the factor %q, which is not a UUID", factorID)
	}
	if code == "" {
		return hub.Session{}, errors.New("no code was typed")
	}
	var challenge struct {
		ID string `json:"id"`
	}
	path := "/factors/" + factorID
	if err := c.Auth(context.Background(), token, http.MethodPost, path+"/challenge", map[string]string{}, &challenge); err != nil {
		return hub.Session{}, err
	}
	var raw json.RawMessage
	body := map[string]string{"challenge_id": challenge.ID, "code": code}
	if err := c.Auth(context.Background(), token, http.MethodPost, path+"/verify", body, &raw); err != nil {
		return hub.Session{}, err
	}
	return hub.DecodeSession(raw)
}

// Auth refuses a friendly_name the user's factors already have, so each enroll names its own; issuer names the
// factor in the authenticator app, which would show the login's loopback without it.
func runMFA(e *env, args []string) error {
	if len(args) != 1 || args[0] != "enroll" {
		return errUsage
	}
	// The hub asks a login with a verified factor for a session that used it, which a password login never is.
	if email := os.Getenv(emailEnv); email != "" {
		return fmt.Errorf("%s is set: this shell logs in as %s, an agent's login, whose password cannot pass a second factor; to enroll one on your own login, unset %s and %s",
			emailEnv, email, emailEnv, passwordEnv)
	}
	c, s, err := e.connect()
	if err != nil {
		return err
	}
	name := "device-access " + time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	var factor struct {
		ID   string `json:"id"`
		TOTP struct {
			Secret string `json:"secret"`
			URI    string `json:"uri"`
		} `json:"totp"`
	}
	body := map[string]string{"friendly_name": name, "factor_type": "totp", "issuer": "device-access"}
	if err := c.Auth(context.Background(), s.AccessToken, http.MethodPost, "/factors", body, &factor); err != nil {
		return err
	}
	e.out.print(factor.TOTP.URI)
	e.out.print(factor.TOTP.Secret)
	e.out.say("the two lines above are the factor's otpauth URI and its secret, a secret like a password: add the factor %q to an authenticator app (a QR code made of the URI, or the secret typed in), then type the code the app shows", name)
	code, err := newPrompt(e.out).line("code:")
	if err != nil {
		return err
	}
	raised, err := verifyTOTP(c, s.AccessToken, factor.ID, strings.TrimSpace(code))
	if err != nil {
		return fmt.Errorf("%w; the factor stays unverified: run device-access mfa enroll again", err)
	}
	if err := e.keep(raised); err != nil {
		return err
	}
	e.out.say("the second factor %q is verified and this session used it (aal2); on another machine run device-access login again", name)
	return nil
}

// logout ends the session on the hub, so that its refresh token stops working, and deletes it here; the hub link
// stays.
func runLogout(e *env, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	kept, found, err := readJSON[keptSession](e.store, sessionItem())
	if err != nil {
		return err
	}
	if !found {
		e.out.say("no session in %s", e.store.Where())
		return nil
	}
	if kept.Hub != e.link.URL {
		e.out.say("the session is of %s, not of the hub link here: the hub did not end it", kept.Hub)
	} else if err := hub.New(e.link).Auth(context.Background(), kept.AccessToken, http.MethodPost, "/logout?scope=local", nil, nil); err != nil {
		e.out.say("the hub did not end the session (%v); it stays valid there until it expires", err)
	}
	if err := e.store.Delete(sessionItem()); err != nil {
		return err
	}
	again := "device-access login logs in again"
	if os.Getenv(emailEnv) != "" {
		again = "the next command " + agentLogsInAgain
	}
	e.out.say("deleted the session of %s from %s; %s", kept.Email, e.store.Where(), again)
	return nil
}

// golang.org/x/term is not a dependency, so nothing turns the terminal's echo off; login --password says so.
type prompt struct {
	in  *bufio.Reader
	out *output
}

func newPrompt(out *output) *prompt {
	return &prompt{in: bufio.NewReader(io.LimitReader(os.Stdin, maxStdinBytes)), out: out}
}

func (p *prompt) line(question string) (string, error) {
	p.out.say("%s", question)
	text, err := p.in.ReadString('\n')
	if errors.Is(err, io.EOF) && text != "" {
		err = nil
	}
	if errors.Is(err, io.EOF) {
		return "", fmt.Errorf("stdin ended before the answer to %q", question)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(text, "\r\n"), nil
}

func stdinIsTerminal() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// On Windows rundll32 url.dll opens it with no shell between, so the URL's & stay; xdg-open only with a display, since
// over ssh it would start a text browser in the login's terminal. The URL holds only the public code challenge.
func openInBrowser(target string) error {
	var cmd *exec.Cmd
	switch {
	case runtime.GOOS == "darwin":
		cmd = exec.Command("open", target)
	case runtime.GOOS == "windows":
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", target)
	case os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "":
		return fmt.Errorf("no desktop session here: DISPLAY and WAYLAND_DISPLAY are unset; a browser on another machine reaches this login through ssh -L %d:127.0.0.1:%d", loginPort, loginPort)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
