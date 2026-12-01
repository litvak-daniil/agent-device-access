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

// The issuer mode, all explicit (docs/design/supabase-issuer.md §3.2): with DEVICE_ACCESS_ISSUER set, or else a sign-in
// link kept by login (cli/signin_link.go), every owner signing goes through the issuer and the local owner key is never read;
// with neither, the CLI is in the local mode and DEVICE_ACCESS_ISSUER_KEY is not read.
const (
	issuerEnv      = "DEVICE_ACCESS_ISSUER"       // the project URL, https://<ref>.supabase.co
	issuerKeyEnv   = "DEVICE_ACCESS_ISSUER_KEY"   // the project's publishable key, sent as apikey; required with the URL
	issuerTokenEnv = "DEVICE_ACCESS_ISSUER_TOKEN" // an access token used instead of the stored session (tests, CI)
)

const (
	// issuerTimeout: Supabase answers 504 when an Edge Function has not answered within 150 s ("Request idle timeout:
	// 150s", https://supabase.com/docs/guides/functions/limits), so the CLI waits a little longer and shows that answer.
	issuerTimeout = 160 * time.Second
	// refreshBefore: an access token this close to its expiry counts as expired, so that it does not expire on the way.
	refreshBefore  = 60 * time.Second
	maxAnswerBytes = 1 << 20
	functionPath   = "/functions/v1/issuer"
)

// issuer is the client of the issuer function (§3.3) and of the project's Supabase Auth.
type issuer struct {
	base    string // the project URL without a trailing "/"
	apiKey  string
	source  string // where base and apiKey came from, for status and link
	fromEnv bool   // from DEVICE_ACCESS_ISSUER and DEVICE_ACCESS_ISSUER_KEY, which win over a kept sign-in link
	token   string // DEVICE_ACCESS_ISSUER_TOKEN; "" means the stored session
	store   Store
	http    *http.Client
	owner   ed25519.PublicKey // GET /owner-key, fetched once per run
}

func newIssuer(base, key, source string, fromEnv bool, store Store) *issuer {
	return &issuer{base: base, apiKey: key, source: source, fromEnv: fromEnv, token: os.Getenv(issuerTokenEnv), store: store,
		http: wire.NoRedirectHTTP(issuerTimeout)}
}

// openIssuer is the issuer of DEVICE_ACCESS_ISSUER (which then needs DEVICE_ACCESS_ISSUER_KEY), else of the sign-in link
// login kept, else nil: the local mode.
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

// needIssuer is the error of a command that exists only in the issuer mode.
func needIssuer(command string) error {
	return fmt.Errorf("%s works only in the issuer mode: run device-access login <sign-in link> (the owner's device-access link prints it), or set %s to the project URL and %s to its publishable key",
		command, issuerEnv, issuerKeyEnv)
}

// loggedIn: an access token is at hand, DEVICE_ACCESS_ISSUER_TOKEN or the session login kept (maybe expired: the call
// refreshes it).
func (c *issuer) loggedIn() (bool, error) {
	if c.token != "" {
		return true, nil
	}
	session, err := readJSON[issuerSession](c.store, issuerSessionAccount)
	return session.AccessToken != "", err
}

// issuerSession is what login keeps in the store account issuer-session.
type issuerSession struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"` // unix seconds
	UserID       string `json:"user_id"`
	Email        string `json:"email"`
}

// accessToken is DEVICE_ACCESS_ISSUER_TOKEN when it is set; else the stored session's, refreshed once when it expired.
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

// authGrant is POST ${ISSUER}/auth/v1/token?grant_type=<grant> with the apikey header, and the session it answers.
// Checked against the sources: supabase-js packages/core/auth-js/src/GoTrueClient.ts at f39eb72
// (https://github.com/supabase/supabase-js/blob/f39eb7232ac7b2ff7f85cc9d5b0ff250e41147af/packages/core/auth-js/src/GoTrueClient.ts):
// `_exchangeCodeForSession` posts {auth_code, code_verifier} to /token?grant_type=pkce and `_refreshAccessToken`
// posts {refresh_token} to /token?grant_type=refresh_token. The server, supabase/auth at 0725a1d
// (https://github.com/supabase/auth/tree/0725a1d90cd9fbbb2a26f3baf18afd400a436f66): internal/api/token.go
// (the grant_type switch, PKCEGrantParams), internal/api/token_refresh.go (RefreshTokenGrantParams),
// internal/tokens/service.go (AccessTokenResponse: access_token, expires_in, expires_at, refresh_token, user) and
// internal/models/user.go (user.id, user.email).
func (c *issuer) authGrant(grant string, body any) (issuerSession, error) {
	what := "the " + grant + " grant"
	raw, err := c.authSend(http.MethodPost, "/token?grant_type="+grant, "", what, body)
	if err != nil {
		return issuerSession{}, err
	}
	return sessionFrom(raw, what)
}

// sessionFrom reads Supabase Auth's AccessTokenResponse (internal/tokens/service.go), the answer of every grant and of
// POST /factors/{id}/verify (internal/api/mfa.go verifyTOTPFactor); what names the call for the error. The session's
// expiry is expires_at, which Auth sets on every such answer (service.go, next to expires_in); without it the answer is
// an error, not an expiry guessed from expires_in.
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

// authSend is one call to the project's Supabase Auth (${ISSUER}/auth/v1<path>): the body of a 2xx answer, or an
// error that names the status, the call (what: "the pkce grant", "POST /factors/<id>/verify") and Auth's error text.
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

// authCall is one call to the project's Supabase Auth with the user's access token: a 2xx answer is decoded into out,
// any other is authSend's error.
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

// send makes one call with the headers of §3.3 (apikey, Content-Type, and Authorization when bearer is not "") and
// returns any status with the body. A token is sent only in the header, never in a URL or an error.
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

// function calls one route of the issuer function with the caller's access token.
func (c *issuer) function(method, route string, body any) (int, []byte, error) {
	token, err := c.accessToken()
	if err != nil {
		return 0, nil, err
	}
	return c.send(method, c.base+functionPath+route, token, body)
}

// call is one route of the issuer function: a 2xx answer is decoded into out, any other is an error that names the
// HTTP status and the issuer's error.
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

// errorText is the error an answer names: the issuer's {"error"}, Supabase Auth's {"error_description"} or {"msg"},
// the platform's {"message"}, with control and format characters removed (it reaches the terminal), at full length; else the start of the body, quoted, which %q
// already keeps free of control and format characters.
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

// ownerKey is the owner key the issuer signs with: GET /owner-key, once per run.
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

// signInvite has the issuer sign the invite (POST /sign-invite) and takes the blob only when it holds exactly this
// invite, signed by the owner key the invite names. The invite carries its one-time seed to the issuer.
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

// registerDevice gives the issuer the pinned node key of a device (POST /devices, an upsert), which it puts in passes.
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

// passRequest is the body of POST /pass: only the public sender key leaves this machine. Sub is the owner's: the
// pass is signed for that name and no rule applies.
type passRequest struct {
	SenderKey string   `json:"sender_key"`
	Devices   []string `json:"devices"`
	Kinds     []string `json:"kinds"`
	Days      int      `json:"days"`
	Agent     string   `json:"agent,omitempty"`
	Sub       string   `json:"sub,omitempty"`
}

// passAnswer is 200 {"pass","jti","exp","sub","via"} or 202 {"request_id","status":"pending"}. The expiry is read
// from the signed pass itself. A request id is the uuid of the requests row (supabase/migrations), a JSON string. Via
// says how the issuer granted the pass, in the audit's words ("rule", "approval", "owner"); an issuer deployed before
// the field leaves it "".
type passAnswer struct {
	Pass      string `json:"pass"`
	Jti       string `json:"jti"`
	Sub       string `json:"sub"`
	Via       string `json:"via"`
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
}

// requestPass is POST /pass: 200 with the pass, or 202 when the request waits for the owner's approval.
func (c *issuer) requestPass(request passRequest) (int, passAnswer, error) {
	var answer passAnswer
	status, err := c.call(http.MethodPost, "/pass", request, &answer)
	if err != nil {
		return status, answer, err
	}
	switch {
	case status == http.StatusOK:
		return status, answer, nil
	case status == http.StatusAccepted && answer.Status == "pending" && answer.RequestID != "":
		return status, answer, nil
	}
	return status, answer, fmt.Errorf("the issuer answered %d to POST /pass without a pass or a pending request id", status)
}

// issuedIdentity checks the issuer's pass against the key it was asked for and gives the user's identity, as `use`
// takes it from a bundle.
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

// pendingRequest is one row of GET /requests.
type pendingRequest struct {
	ID        string   `json:"id"`
	Email     string   `json:"email"`
	Devices   []string `json:"devices"`
	Kinds     []string `json:"kinds"`
	Days      int      `json:"days"`
	Agent     string   `json:"agent"`
	CreatedAt string   `json:"created_at"`
}

// pending is GET /requests (admin): the requests that wait for the owner's approval.
func (c *issuer) pending() ([]pendingRequest, error) {
	var answer struct {
		Requests []pendingRequest `json:"requests"`
	}
	_, err := c.call(http.MethodGet, "/requests", nil, &answer)
	return answer.Requests, err
}

// approve is POST /approve (admin); the request id is sent as the text the owner typed.
func (c *issuer) approve(id string) error {
	var answer struct {
		Status string `json:"status"`
	}
	if _, err := c.call(http.MethodPost, "/approve", map[string]string{"request_id": id}, &answer); err != nil {
		return err
	}
	if answer.Status != "approved" {
		return fmt.Errorf("the issuer answered status %q to POST /approve, not approved", answer.Status)
	}
	return nil
}

// revokeAnswer is the body of POST /revoke, on 200 and on 502 alike; on 502 Error says which step failed.
type revokeAnswer struct {
	Error   string `json:"error"`
	RevSeq  int64  `json:"rev_seq"`
	Results []struct {
		Gateway string `json:"gateway"`
		Status  any    `json:"status"`
		Detail  string `json:"detail"`
	} `json:"results"`
}

// revoke is POST /revoke: 200 when a gateway took the new owner record and one serves it back, 502 with the same body
// when none took it or none serves it (§3.8.3; the issuer stored the state, the same revoke publishes it again).
func (c *issuer) revoke(jti string) (int, revokeAnswer, error) {
	var answer revokeAnswer
	status, raw, err := c.function(http.MethodPost, "/revoke", map[string]string{"jti": jti})
	if err != nil {
		return 0, answer, err
	}
	if status != http.StatusOK && status != http.StatusBadGateway {
		return status, answer, fmt.Errorf("the issuer answered %d to POST /revoke: %s", status, errorText(raw))
	}
	if err := json.Unmarshal(raw, &answer); err != nil || len(answer.Results) == 0 {
		return status, answer, fmt.Errorf("the issuer answered %d to POST /revoke without the gateways' results: %s", status, errorText(raw))
	}
	return status, answer, nil
}

// importBody is POST /import (§3.8.5): the Mac's owner-record state, its revoked passes and its ledger of granted
// passes, each {jti: exp} with exp in whole seconds.
type importBody struct {
	RevSeq      int64            `json:"rev_seq"`
	TimestampUs uint64           `json:"timestamp_us"`
	Revoked     map[string]int64 `json:"revoked"`
	Passes      map[string]int64 `json:"passes"`
}

// importLedger is POST /import (admin) and returns the issuer's answer as compact JSON with sorted keys; the design
// fixes no shape for it, so the CLI shows it as it is.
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
