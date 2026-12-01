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

// login is OAuth 2.0 with PKCE (RFC 7636, S256) against the project's Supabase Auth, the browser coming back to a
// redirect on the loopback (RFC 8252 §7.3). The authorize parameters are those of supabase-js `_getUrlForProvider`
// (packages/core/auth-js/src/GoTrueClient.ts at f39eb72: provider, redirect_to, code_challenge,
// code_challenge_method "s256") and of supabase/auth at 0725a1d internal/api/external.go
// `GetExternalProviderRedirectURL` (reads exactly these; internal/models/flow_state.go takes "s256" or "plain").
const (
	loginWait         = 5 * time.Minute
	loginCallbackPath = "/callback"
	// callbackQueue: the callbacks that may wait for the login at once; one more is answered 503 and changes nothing.
	callbackQueue = 8
	// maxStdinBytes bounds what the CLI reads from stdin: a bundle (`use -`) and the prompts' answers.
	maxStdinBytes = 64 << 10
	maxShownRunes = 300
)

var (
	// loginPort is the fixed port of the redirect URL that the project's redirect allow list names (§3.2.5). Tests set
	// 0, a free port; nothing else changes it.
	loginPort = 53682
	// openBrowser shows the URL in the user's browser; tests put a browser of their own here.
	openBrowser    = openInBrowser
	loginProviders = map[string]bool{"google": true, "github": true}
)

// login opens the provider's login in the browser, waits for the redirect on 127.0.0.1, exchanges the code with this
// process's verifier, asks the second factor (§3.8.4) and keeps the session in the store.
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

// oauthSession is the browser's part of the login: it ends with the session of the first code whose exchange works.
// A callback that brings an error, or a code that Auth refuses, is said and the login keeps waiting, so that a web page
// or a local process that reaches the loopback cannot end it (§3.8.6).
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
	out.say("log in with %s in the browser; if it does not open, open this URL yourself (waiting up to %v; Ctrl-C ends it):", provider, loginWait)
	out.say("%s", authorize)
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
			return issuerSession{}, fmt.Errorf("no login came back to %s within %v: run device-access login again", redirect, loginWait)
		}
	}
}

// loginPassword signs in a user the owner created with an email and a password (§3.8.6): POST
// /token?grant_type=password {email, password} (supabase/auth at 0725a1d internal/api/token.go PasswordGrantParams
// {email, phone, password} and the "password" case of the grant switch; supabase-js GoTrueClient.ts at f39eb72
// signInWithPassword posts {email, password} there), then the second factor as after the browser's login.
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

// keepLogin asks the second factor when the account has one, then keeps the session in the store.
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
	p.out.say("logged in as %s (%s); the session is in %s", printable(who), level, iss.store.Where())
	return nil
}

// pkcePair is a code verifier of 43 characters from 32 random bytes and its challenge BASE64URL(SHA256(verifier))
// (RFC 7636 §4.1, §4.2), as supabase/auth internal/security/pkce.go `VerifyPKCEChallenge` checks it.
func pkcePair() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	verifier := wire.B64(raw)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, wire.B64(sum[:]), nil
}

// callbackEvent is a request to the callback that carries something: a code, or the error Supabase Auth named, made
// printable already.
type callbackEvent struct {
	code string
	err  string
}

// callbackHandler answers only a request that carries a code (Supabase Auth adds ?code=<auth code>,
// internal/api/verify.go `prepPKCERedirectURL`) and hands the code to the login. A request with
// ?error=..&error_description=.. (internal/api/external.go `redirectErrors`) is refused with 400 and its text, made
// printable, is handed on to be said; it ends nothing. No state parameter: a code is worth nothing without this
// process's verifier, and RFC 9700 §2.1 says a client that ensured the server supports PKCE "MAY rely on the CSRF
// protection provided by PKCE".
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

// prompt asks the person at the terminal on stderr and reads each answer as one line of stdin. golang.org/x/term is
// not a dependency of this module, so nothing here turns the terminal's echo off; login --password says so.
type prompt struct {
	in  *bufio.Reader
	out *output
}

func newPrompt(out *output) *prompt {
	return &prompt{in: bufio.NewReader(io.LimitReader(os.Stdin, maxStdinBytes)), out: out}
}

// line asks the question and returns the next line of stdin without its line end; stdin that ends first is an error.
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

// stdinIsTerminal: stdin is a character device, a terminal, not a pipe or a file.
func stdinIsTerminal() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// printable is text from outside (the login's callback, an answer of Supabase Auth, the failure a renewal item keeps)
// made safe to show on the terminal: control characters are removed, so an escape sequence cannot write to the screen
// or the clipboard, and so are format characters, so a bidi override cannot reorder what is shown; it is cut at
// maxShownRunes.
func printable(text string) string {
	shown := []rune(withoutControls(text))
	if len(shown) > maxShownRunes {
		return string(shown[:maxShownRunes]) + "..."
	}
	return string(shown)
}

// withoutControls is text from outside with its control (Cc) and format (Cf) characters removed, at its full length:
// for the issuer's and Auth's error texts and relayed gateway answers, which say which step failed and are bounded by
// the issuer, so cutting them would hide the reason.
func withoutControls(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text)
}

// openInBrowser hands the URL to the system's opener and does not wait for it: `open` on macOS; on Windows rundll32
// with url.dll's FileProtocolHandler, which opens it in the default browser with no shell between, so the URL's & stay
// as they are; `xdg-open` elsewhere, only in a desktop session (DISPLAY or WAYLAND_DISPLAY set): over ssh it would
// find no browser, or start a text one in the terminal the login waits in. The URL holds only the code challenge,
// which is public, so it may stand in a process's arguments.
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

// logout deletes the session login kept on this machine; it does not end the session at Supabase Auth, where its
// tokens stay valid until they expire. A kept lab link stays, so that login works again without it.
func logout(store Store, iss *issuer, out *output) error {
	if err := store.Delete(issuerSessionAccount); err != nil {
		return err
	}
	out.say("deleted the issuer session from %s (Supabase Auth ends it only when its tokens expire)", store.Where())
	if iss != nil && !iss.fromEnv {
		out.say("the lab link stays (%s): device-access login logs in again; delete that file to forget the lab", iss.source)
	}
	return nil
}
