package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// login is OAuth 2.0 with PKCE (RFC 7636, S256) against Supabase Auth, redirecting to the loopback (RFC 8252 §7.3).
const (
	loginWait         = 5 * time.Minute
	loginCallbackPath = "/callback"
	callbackQueue     = 8
	maxStdinBytes     = 64 << 10
	maxShownRunes     = 300
)

var (
	// The project's redirect allow list names this port; tests set 0.
	loginPort      = 53682
	openBrowser    = openInBrowser
	loginProviders = map[string]bool{"google": true, "github": true}
)

func login(iss *issuer, provider string, p *prompt) error {
	if !loginProviders[provider] {
		return fmt.Errorf("--provider %q is not github or google", provider)
	}
	session, err := oauthSession(iss, provider, p.out)
	if err != nil {
		return err
	}
	return keepLogin(iss, session, p)
}

// An error callback or a refused code does not end the login, so a page or process reaching the loopback cannot.
func oauthSession(iss *issuer, provider string, out *output) (issuerSession, error) {
	verifier, challenge, err := pkcePair()
	if err != nil {
		return issuerSession{}, err
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", loginPort))
	if err != nil {
		return issuerSession{}, fmt.Errorf("cannot listen on 127.0.0.1:%d for the login's redirect (%w); the port is fixed in the project's redirect URLs: stop what holds it", loginPort, err)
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
	authorize := iss.base + "/auth/v1/authorize?" + query.Encode()
	out.say("log in with %s in the browser within %s; if it does not open, open %s", provider, durationText(loginWait), authorize)
	if err := openBrowser(authorize); err != nil {
		out.say("could not open a browser (%v): open the URL above yourself", err)
	}
	deadline := time.After(loginWait)
	for {
		select {
		case event := <-events:
			if event.code == "" {
				out.say("the login came back with an error of Supabase Auth: %s; still waiting for a login (Ctrl-C ends it)", event.err)
				continue
			}
			session, err := iss.authGrant("pkce", map[string]string{"auth_code": event.code, "code_verifier": verifier})
			if err != nil {
				out.say("a code that came back to the login was refused: %s; still waiting for a login (Ctrl-C ends it)", printable(err.Error()))
				continue
			}
			return session, nil
		case <-deadline:
			return issuerSession{}, fmt.Errorf("no login came back to %s within %s: run device-access login again", redirect, durationText(loginWait))
		}
	}
}

func loginPassword(iss *issuer, email string, p *prompt) error {
	if email == "" {
		answer, err := p.line("email:")
		if err != nil {
			return err
		}
		email = strings.TrimSpace(answer)
	}
	if email == "" {
		return errors.New("no email was given")
	}
	question := "password (one line of stdin):"
	if stdinIsTerminal() {
		question = "password (it shows as you type it: pipe it in from a password manager to keep it off the screen):"
	}
	password, err := p.line(question)
	if err != nil {
		return err
	}
	if password == "" {
		return errors.New("no password was given")
	}
	session, err := iss.authGrant("password", map[string]string{"email": email, "password": password})
	if err != nil {
		return err
	}
	return keepLogin(iss, session, p)
}

func keepLogin(iss *issuer, session issuerSession, p *prompt) error {
	session, level, err := iss.secondFactor(session, p)
	if err != nil {
		return err
	}
	if err := writeJSON(iss.store, issuerSessionAccount, session); err != nil {
		return err
	}
	who := session.Email
	if who == "" {
		who = "user " + session.UserID
	}
	// Only a login with a second factor names its level (aal2); aal1 is every other login's.
	shown := ""
	if level != aal1 {
		shown = " (" + level + ")"
	}
	p.out.say("logged in as %s%s", printable(who), shown)
	return nil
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
			event.err = printable(query.Get("error_description") + " (" + query.Get("error") + ")")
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

// printable drops control characters (escape sequences) and format characters (bidi reordering), cut at maxShownRunes.
func printable(text string) string {
	shown := []rune(withoutControls(text))
	if len(shown) > maxShownRunes {
		return string(shown[:maxShownRunes]) + "..."
	}
	return string(shown)
}

// withoutControls keeps the full length: the issuer bounds these texts, and cutting them would hide the reason.
func withoutControls(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text)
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
