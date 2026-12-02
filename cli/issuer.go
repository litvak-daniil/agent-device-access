package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// Issuer mode (DEVICE_ACCESS_ISSUER or a kept sign-in link): owner signing goes through it, never the local key.
const (
	issuerEnv      = "DEVICE_ACCESS_ISSUER"
	issuerKeyEnv   = "DEVICE_ACCESS_ISSUER_KEY"
	issuerTokenEnv = "DEVICE_ACCESS_ISSUER_TOKEN" // overrides the stored session (tests, CI)
)

const (
	// Supabase answers 504 after 150 s of an idle Edge Function (functions/limits docs); wait a little longer.
	issuerTimeout  = 160 * time.Second
	refreshBefore  = 60 * time.Second
	maxAnswerBytes = 1 << 20
	functionPath   = "/functions/v1/issuer"
)

type issuer struct {
	base    string
	apiKey  string
	source  string
	fromEnv bool
	token   string
	store   Store
	http    *http.Client
	owner   ed25519.PublicKey
}

func newIssuer(base, key, source string, fromEnv bool, store Store) *issuer {
	return &issuer{base: base, apiKey: key, source: source, fromEnv: fromEnv, token: os.Getenv(issuerTokenEnv), store: store,
		http: wire.NoRedirectHTTP(issuerTimeout)}
}

func (c *issuer) within(timeout time.Duration) *issuer {
	quick := *c
	quick.http = wire.NoRedirectHTTP(timeout)
	return &quick
}

func (c *issuer) identityText() string {
	return fmt.Sprintf("the issuer %s (from %s)", c.base, c.source)
}

// openIssuer: DEVICE_ACCESS_ISSUER wins over the kept sign-in link; nil means the local mode.
func openIssuer(store Store) (*issuer, error) {
	base := strings.TrimRight(os.Getenv(issuerEnv), "/")
	if base == "" {
		linkBase, linkKey, path, found, err := storedSignInLink()
		if err != nil || !found {
			return nil, err
		}
		return newIssuer(linkBase, linkKey, "the sign-in link in "+path, false, store), nil
	}
	if err := checkIssuerURL(base, issuerEnv); err != nil {
		return nil, err
	}
	key := os.Getenv(issuerKeyEnv)
	if key == "" {
		return nil, fmt.Errorf("%s is set, but %s is not: set it to the project's publishable key", issuerEnv, issuerKeyEnv)
	}
	return newIssuer(base, key, issuerEnv, true, store), nil
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func needIssuer(command string) error {
	return fmt.Errorf("%s works only in the issuer mode: run device-access login <sign-in link> (the owner's device-access link prints it), or set %s to the project URL and %s to its publishable key",
		command, issuerEnv, issuerKeyEnv)
}

func (c *issuer) loggedIn() (bool, error) {
	if c.token != "" {
		return true, nil
	}
	session, err := readJSON[issuerSession](c.store, issuerSessionAccount)
	return session.AccessToken != "", err
}

type issuerSession struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"` // unix seconds
	UserID       string `json:"user_id"`
	Email        string `json:"email"`
}

// Supabase Auth rotates the refresh token on use, so the new session is stored before any call uses it.
func (c *issuer) accessToken() (string, error) {
	if c.token != "" {
		return c.token, nil
	}
	session, err := readJSON[issuerSession](c.store, issuerSessionAccount)
	if err != nil {
		return "", err
	}
	if session.AccessToken == "" {
		return "", fmt.Errorf("not logged in to the issuer (no %s in %s): run device-access login, or set %s", issuerSessionAccount, c.store.Where(), issuerTokenEnv)
	}
	if time.Now().Add(refreshBefore).Before(time.Unix(session.ExpiresAt, 0)) {
		return session.AccessToken, nil
	}
	refreshed, err := c.authGrant("refresh_token", map[string]string{"refresh_token": session.RefreshToken})
	if err != nil {
		return "", fmt.Errorf("the issuer session expired and its refresh failed (%w): run device-access login", err)
	}
	if err := writeJSON(c.store, issuerSessionAccount, refreshed); err != nil {
		return "", err
	}
	return refreshed.AccessToken, nil
}

// authGrant is POST /auth/v1/token?grant_type=<grant>; shapes as in supabase/auth internal/api/token.go.
func (c *issuer) authGrant(grant string, body any) (issuerSession, error) {
	what := "the " + grant + " grant"
	raw, err := c.authSend(http.MethodPost, "/token?grant_type="+grant, "", what, body)
	if err != nil {
		return issuerSession{}, err
	}
	return sessionFrom(raw, what)
}

// Auth sets expires_at on every session answer; one without it is an error, not guessed from expires_in.
func sessionFrom(raw []byte, what string) (issuerSession, error) {
	var answer struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresAt    int64  `json:"expires_at"`
		User         struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"user"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return issuerSession{}, fmt.Errorf("the answer of Supabase Auth to %s is not its token JSON: %w", what, err)
	}
	if answer.AccessToken == "" || answer.RefreshToken == "" || answer.User.ID == "" {
		return issuerSession{}, fmt.Errorf("the answer of Supabase Auth to %s lacks access_token, refresh_token, expires_at or user.id", what)
	}
	if answer.ExpiresAt == 0 {
		return issuerSession{}, fmt.Errorf("Supabase Auth answered %s without expires_at, so the session's expiry is unknown", what)
	}
	return issuerSession{AccessToken: answer.AccessToken, RefreshToken: answer.RefreshToken, ExpiresAt: answer.ExpiresAt, UserID: answer.User.ID, Email: answer.User.Email}, nil
}

func (c *issuer) authSend(method, path, bearer, what string, body any) ([]byte, error) {
	status, raw, err := c.send(method, c.base+"/auth/v1"+path, bearer, body)
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, fmt.Errorf("Supabase Auth answered %d to %s: %s", status, what, errorText(raw))
	}
	return raw, nil
}

func (c *issuer) authCall(method, path, bearer string, body, out any) error {
	raw, err := c.authSend(method, path, bearer, method+" "+path, body)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("the answer of Supabase Auth to %s %s is not the JSON of its source: %w", method, path, err)
	}
	return nil
}

// A token is sent only in the header, never in a URL or an error.
func (c *issuer) send(method, target, bearer string, body any) (int, []byte, error) {
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		payload = bytes.NewReader(raw)
	}
	request, err := http.NewRequest(method, target, payload)
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("apikey", c.apiKey)
	request.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes))
	return response.StatusCode, raw, err
}

func (c *issuer) function(method, route string, body any) (int, []byte, error) {
	token, err := c.accessToken()
	if err != nil {
		return 0, nil, err
	}
	return c.send(method, c.base+functionPath+route, token, body)
}

func (c *issuer) call(method, route string, body, out any) (int, error) {
	status, raw, err := c.function(method, route, body)
	if err != nil {
		return 0, err
	}
	if status/100 != 2 {
		return status, fmt.Errorf("the issuer answered %d to %s %s: %s", status, method, route, errorText(raw))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return status, fmt.Errorf("the issuer's answer to %s %s is not the JSON of the contract: %w", method, route, err)
	}
	return status, nil
}

// errorText strips control and format characters: the text reaches the terminal.
func errorText(raw []byte) string {
	var body struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		Msg              string `json:"msg"`
		Message          string `json:"message"`
	}
	if json.Unmarshal(raw, &body) == nil {
		text := ""
		switch {
		case body.Error != "" && body.ErrorDescription != "":
			text = body.ErrorDescription + " (" + body.Error + ")"
		case body.Error != "":
			text = body.Error
		case body.Msg != "":
			text = body.Msg
		case body.Message != "":
			text = body.Message
		}
		if text != "" {
			return withoutControls(text)
		}
	}
	if len(raw) == 0 {
		return "no error text"
	}
	return fmt.Sprintf("%q", raw[:min(len(raw), 200)])
}

func (c *issuer) ownerKey() (ed25519.PublicKey, error) {
	if c.owner != nil {
		return c.owner, nil
	}
	var answer struct {
		OwnerKey string `json:"owner_key"`
	}
	if _, err := c.call(http.MethodGet, "/owner-key", nil, &answer); err != nil {
		return nil, err
	}
	key, err := wire.PublicKey(answer.OwnerKey)
	if err != nil {
		return nil, fmt.Errorf("the issuer's owner_key %q is not b64 of 32 bytes", answer.OwnerKey)
	}
	c.owner = key
	return key, nil
}

// The blob is taken only when it holds exactly this invite, signed by the owner key the invite names.
func (c *issuer) signInvite(invite wire.Invite) (string, error) {
	ownerKey, err := wire.PublicKey(invite.OwnerKey)
	if err != nil {
		return "", err
	}
	var answer struct {
		Blob string `json:"blob"`
	}
	if _, err := c.call(http.MethodPost, "/sign-invite", map[string]wire.Invite{"invite": invite}, &answer); err != nil {
		return "", err
	}
	var signed wire.Invite
	if wire.Open(ownerKey, answer.Blob, &signed) != nil || !reflect.DeepEqual(signed, invite) {
		return "", errors.New("the blob the issuer signed is not this invite under the owner key it serves; nothing was published")
	}
	return answer.Blob, nil
}

func (c *issuer) registerDevice(name, key string) error {
	var answer struct {
		OK bool `json:"ok"`
	}
	if _, err := c.call(http.MethodPost, "/devices", map[string]string{"name": name, "key": key}, &answer); err != nil {
		return err
	}
	if !answer.OK {
		return errors.New("the issuer did not answer ok to POST /devices")
	}
	return nil
}

// Only the public sender key leaves this machine. Sub is owner-only: signed for that name, no rule applies.
type passRequest struct {
	SenderKey string   `json:"sender_key"`
	Devices   []string `json:"devices"`
	Kinds     []string `json:"kinds"`
	Days      int      `json:"days"`
	Agent     string   `json:"agent,omitempty"`
	Sub       string   `json:"sub,omitempty"`
}

// The expiry is read from the signed pass itself.
type passAnswer struct {
	Pass string `json:"pass"`
	Jti  string `json:"jti"`
	Sub  string `json:"sub"`
}

func (c *issuer) requestPass(request passRequest) (passAnswer, error) {
	var answer passAnswer
	status, err := c.call(http.MethodPost, "/pass", request, &answer)
	if err != nil {
		return answer, err
	}
	if status != http.StatusOK || answer.Pass == "" {
		return answer, fmt.Errorf("the issuer answered %d to POST /pass without a pass", status)
	}
	return answer, nil
}

func issuedIdentity(key ed25519.PrivateKey, answer passAnswer) (identity, error) {
	id, err := identityFrom(answer.Sub, wire.B64(key.Seed()), answer.Pass, "the issuer's pass and this machine's key")
	if err != nil {
		return identity{}, err
	}
	if id.token.Jti != answer.Jti {
		return identity{}, fmt.Errorf("the issuer's answer names the pass %s, but the pass it holds is %s", withoutControls(answer.Jti), id.token.Jti)
	}
	return id, nil
}

// revokeAnswer is the body on 200 and on 502 alike; on 502 Error names the failed step.
type revokeAnswer struct {
	Error   string `json:"error"`
	RevSeq  int64  `json:"rev_seq"`
	Results []struct {
		Gateway string `json:"gateway"`
		Status  any    `json:"status"`
		Detail  string `json:"detail"`
	} `json:"results"`
}

func (c *issuer) revoke(jti string) (int, revokeAnswer, error) {
	var answer revokeAnswer
	status, raw, err := c.function(http.MethodPost, "/revoke", map[string]string{"jti": jti})
	if err != nil {
		return 0, answer, err
	}
	if status != http.StatusOK && status != http.StatusBadGateway {
		return status, answer, fmt.Errorf("the issuer answered %d to POST /revoke: %s", status, errorText(raw))
	}
	// A 502 before anything was stored (no gateway answered the board read) has no rev_seq: an error like any other.
	if err := json.Unmarshal(raw, &answer); err != nil || answer.RevSeq < 1 {
		return status, answer, fmt.Errorf("the issuer answered %d to POST /revoke: %s", status, errorText(raw))
	}
	return status, answer, nil
}

// release frees the pass's place under the cap without publishing anything, unlike revoke.
func (c *issuer) release(jti string) error {
	var answer struct {
		Released string `json:"released"`
	}
	_, err := c.call(http.MethodPost, "/release", map[string]string{"jti": jti}, &answer)
	return err
}

type importBody struct {
	RevSeq      int64            `json:"rev_seq"`
	TimestampUs uint64           `json:"timestamp_us"`
	Revoked     map[string]int64 `json:"revoked"`
	Passes      map[string]int64 `json:"passes"`
}

// The answer has no fixed shape, so the CLI shows it as compact JSON with sorted keys.
func (c *issuer) importLedger(body importBody) (string, error) {
	var answer map[string]json.RawMessage
	if _, err := c.call(http.MethodPost, "/import", body, &answer); err != nil {
		return "", err
	}
	if answer == nil {
		return "", errors.New("the issuer answered POST /import without a JSON object")
	}
	shown, err := json.Marshal(answer)
	return string(shown), err
}
