package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	testAPIKey    = "sb_publishable_test-key-not-a-real-one"
	testUserID    = "5f0c3a52-0000-4000-8000-000000000001"
	testEmail     = "anna@example.com"
	testCreatedAt = "2026-11-28T10:00:00Z"
)

// The bodies of the contract (docs/design/supabase-issuer.md §3.3), as the fake decodes them: its own types, with
// unknown fields refused, so that a wrong JSON name in the CLI fails here.
type (
	contractPass struct {
		SenderKey string   `json:"sender_key"`
		Devices   []string `json:"devices"`
		Kinds     []string `json:"kinds"`
		Days      int      `json:"days"`
		Agent     *string  `json:"agent"`
		Sub       *string  `json:"sub"`
	}
	contractRevoke struct {
		Jti string `json:"jti"`
	}
	contractSignInvite struct {
		Invite wire.Invite `json:"invite"`
	}
	contractDevice struct {
		Name string `json:"name"`
		Key  string `json:"key"`
	}
	contractPKCE struct {
		AuthCode     string `json:"auth_code"`
		CodeVerifier string `json:"code_verifier"`
	}
	contractRefresh struct {
		RefreshToken string `json:"refresh_token"`
	}
	contractPassword struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	contractEnroll struct {
		FriendlyName string  `json:"friendly_name"`
		FactorType   string  `json:"factor_type"`
		Issuer       *string `json:"issuer"`
	}
	contractVerify struct {
		ChallengeID string `json:"challenge_id"`
		Code        string `json:"code"`
	}
	contractImport struct {
		RevSeq      int64            `json:"rev_seq"`
		TimestampUs uint64           `json:"timestamp_us"`
		Revoked     map[string]int64 `json:"revoked"`
		Passes      map[string]int64 `json:"passes"`
	}
	contractMember struct {
		Email         string   `json:"email"`
		Devices       []string `json:"devices"`
		Kinds         []string `json:"kinds"`
		MaxDays       int      `json:"max_days"`
		MayAddDevices bool     `json:"may_add_devices"`
	}
	contractEmail struct {
		Email string `json:"email"`
	}
	contractName struct {
		Name string `json:"name"`
	}
)

// testEscape is an OSC 52 sequence, which would write to the terminal's clipboard.
const testEscape = "\x1b]52;c;aGVsbG8=\x07"

const (
	testTOTPSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	testTOTPURI    = "otpauth://totp/device-access:anna%40example.com?algorithm=SHA1&digits=6&issuer=device-access&period=30&secret=" + testTOTPSecret
	testTOTPCode   = "123456"
	testPassword   = "correct horse battery staple"
)

// fakeJWT is an access token of the fake Supabase Auth: a JWT whose payload carries the aal claim; name tells one
// token from another. The fake signs nothing: the CLI reads the claim without the signature, as supabase-js does.
func fakeJWT(name, aal string) string {
	header := wire.B64([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := wire.B64([]byte(fmt.Sprintf(`{"sub":%q,"aal":%q,"session_id":%q}`, testUserID, aal, name)))
	return header + "." + payload + ".fake-signature-" + name
}

// fakeUUID is the n-th id of the fake Supabase Auth, in the shape of uuid.UUID.
func fakeUUID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

// fakeFactor is a factor of the user, in the JSON of supabase/auth internal/models/factor.go.
type fakeFactor struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	FriendlyName string `json:"friendly_name"`
	FactorType   string `json:"factor_type"`
}

// fakeIssuer is the issuer function and the Supabase Auth of the tests' own, on the loopback. It checks the headers
// and the exact body of every call, signs passes and invites with a test owner key, and plays the device that joins
// when it signs an invite.
type fakeIssuer struct {
	t       *testing.T
	url     string
	owner   ed25519.PrivateKey
	gateway *fakes.Gateway

	mu            sync.Mutex
	access        string // the access token every function call must carry
	refresh       string // the refresh token the refresh grant takes
	code          string // the auth code the pkce grant takes
	challenge     string // the code challenge the browser took to /authorize
	calls         []string
	grantAtOnce   bool // a user's POST /pass is inside the rule whatever f.rule says; else f.rule decides
	passes        []contractPass
	granted       map[string]*grantedPass // every pass the fake signed, by jti: GET /me answers the live ones
	devices       map[string]string       // registered with POST /devices (or by the test): name, node key
	joinOnSign    bool                    // a device joins under every invite the fake signs
	joined        map[string]string       // the node key of the device that joined under the invite of each name
	invites       []wire.Invite
	devicesStatus int      // when not 0, what POST /devices answers
	revokeStatus  int      // what POST /revoke answers: 200, 502 (stored, not published) or 409 (the users' list is full)
	revoked       []string // the jti of every POST /revoke, in the order they came
	tamper        string   // "invite": sign another invite seed; "jti": name another jti; "sender": sign for another key;
	// "escapes": terminal escapes in the answer's jti and in the refusal of a request outside the rule

	aal        string // the level of every session the fake issues: aal1 until a factor is verified
	password   string // the password the password grant takes; "" takes none
	totpCode   string // the code every TOTP factor takes
	factors    []fakeFactor
	challenges map[string]string // challenge id: factor id
	logins     []contractPassword
	enrolls    []contractEnroll
	imports    []contractImport

	noExpiresAt bool // the token answers lack expires_at (they still carry expires_in)

	issuedAgo  time.Duration // a user's pass is signed as if granted this long ago: its exp is that much nearer
	renamedSub string        // when set, the rule's sub in a user's pass instead of "anna" (the owner renamed the rule)
	passStatus int           // when not 0, what POST /pass answers, with the platform's {"message"}
	duringPass func()        // when set, runs as a user's pass is granted, before the answer: another command meanwhile
	meStatus   int           // when not 0, what GET /me answers, with the platform's {"message"}
	noLive     bool          // GET /me answers without "live", as a function deployed before it

	// The member flow (design §3.11). admin: the caller is the owner (true unless a test plays a member); rule: the caller's
	// rule, which grants a user's POST /pass inside it and which GET /me answers (nil: no rule).
	admin          bool
	rule           *ruleAnswer
	members        map[string]contractMember // by email, POST /member-add
	memberRequests []contractMember
	liveOfMember   []string // the jtis POST /member-remove revokes
	// removeStatus and removeFields: what POST /member-remove answers instead of 200, and fields its answer adds.
	removeStatus int
	removeFields map[string]any
	revokedByAdd []string // the jtis POST /member-add revokes: the member's live passes the new rule does not cover
	removed      []string // the devices POST /device-remove took off
	// withoutMemberRoutes: the function of v0.4.0, which answers 404 to the routes the member flow added.
	withoutMemberRoutes bool
}

// newIssuerTest makes a machine of the test's own (a file store and the config in a temp dir, a fake gateway) in
// issuer mode against a fake issuer.
func newIssuerTest(t *testing.T) (*fakeIssuer, fileStore) {
	gateway := fakes.NewGateway()
	t.Cleanup(gateway.Stop)
	config := t.TempDir()
	for name, value := range map[string]string{
		"XDG_CONFIG_HOME": config, "DEVICE_ACCESS_STORE": "file", "DEVICE_ACCESS_KNOWN_DEVICES": "",
		"DEVICE_ACCESS_BUNDLE": "", "DEVICE_ACCESS_SENDER": "", "DEVICE_ACCESS_GATEWAYS": gateway.URL(),
		"DEVICE_ACCESS_RELAYS": "wss://relay.test", issuerTokenEnv: "",
	} {
		t.Setenv(name, value)
	}
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeIssuer{
		t: t, owner: owner, gateway: gateway, granted: map[string]*grantedPass{},
		devices: map[string]string{}, joined: map[string]string{}, revokeStatus: http.StatusOK,
		aal: "aal1", totpCode: testTOTPCode, challenges: map[string]string{}, admin: true, members: map[string]contractMember{},
	}
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	f.url = server.URL
	t.Setenv(issuerEnv, server.URL)
	t.Setenv(issuerKeyEnv, testAPIKey)
	return f, fileStore{dir: filepath.Join(config, "device-access", "secrets")}
}

func (f *fakeIssuer) with(do func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	do()
}

// loggedIn stores a session as login would, with an hour left, and makes the fake take its access token.
func (f *fakeIssuer) loggedIn(t *testing.T, store Store) {
	t.Helper()
	session := issuerSession{AccessToken: fakeJWT("access-1", "aal1"), RefreshToken: "refresh-1", ExpiresAt: time.Now().Add(time.Hour).Unix(), UserID: testUserID, Email: testEmail}
	if err := writeJSON(store, issuerSessionAccount, session); err != nil {
		t.Fatal(err)
	}
	f.with(func() { f.access, f.refresh = session.AccessToken, "refresh-1" })
}

func (f *fakeIssuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	if got := r.Header.Get("apikey"); got != testAPIKey {
		f.t.Errorf("%s %s: apikey %q", r.Method, r.URL.Path, got)
	}
	if got := r.Header.Get("Content-Type"); got != "application/json" {
		f.t.Errorf("%s %s: Content-Type %q", r.Method, r.URL.Path, got)
	}
	if strings.HasPrefix(r.URL.Path, "/auth/v1/") {
		f.auth(w, r)
		return
	}
	route, ok := strings.CutPrefix(r.URL.Path, "/functions/v1/issuer")
	if !ok {
		reply(w, http.StatusNotFound, map[string]any{"error": "no such path"})
		return
	}
	if got := r.Header.Get("Authorization"); got != "Bearer "+f.access {
		f.t.Errorf("%s %s: Authorization %q, want the bearer %q", r.Method, route, got, f.access)
		reply(w, http.StatusUnauthorized, map[string]any{"msg": "Invalid JWT"})
		return
	}
	if f.withoutMemberRoutes && slices.Contains([]string{"/me", "/members", "/member-add", "/member-remove", "/device-remove"}, route) {
		reply(w, http.StatusNotFound, map[string]any{"error": "no route " + route + "; the routes are /owner-key /pass ..."})
		return
	}
	switch r.Method + " " + route {
	case "GET /owner-key":
		reply(w, http.StatusOK, map[string]any{"owner_key": wire.B64(f.owner.Public().(ed25519.PublicKey))})
	case "POST /pass":
		f.pass(w, r)
	case "POST /revoke":
		var body contractRevoke
		if decode(f.t, w, r, &body) {
			f.revoked = append(f.revoked, body.Jti)
			if f.revokeStatus == http.StatusConflict { // handlers.ts revokeFullText: nothing was stored
				reply(w, http.StatusConflict, map[string]any{"error": "the owner record has no room for this revoke: 17 revoked passes would be listed, over the 16 a revoke may list"})
				return
			}
			if pass, ok := f.granted[body.Jti]; ok && f.revokeStatus != http.StatusNotFound {
				pass.revoked = true
			}
			if f.revokeStatus == http.StatusNotFound {
				reply(w, http.StatusNotFound, map[string]any{"error": body.Jti + " is not a pass this issuer granted or imported"})
				return
			}
			results := []map[string]any{{"gateway": "https://pkarr.pubky.app", "status": 503, "detail": "unavailable"}}
			if f.revokeStatus == http.StatusOK {
				results = append(results, map[string]any{"gateway": "https://relay.pkarr.org", "status": 204, "detail": ""})
			}
			answer := map[string]any{"rev_seq": 3, "timestamp_us": int64(1795187811500246), "results": results,
				"read_back": []map[string]any{{"gateway": "https://pkarr.pubky.app", "timestamp_us": nil}}}
			if f.revokeStatus == http.StatusBadGateway {
				// The issuer's text when a gateway took the record but none serves it back (handlers.ts, §3.8.3).
				answer["error"] = "published but not read back: no gateway serves timestamp 1795187811500246; rev_seq 3 is stored: revoke " + body.Jti + " again to publish it\x1b]52;c;x\x07"
			}
			reply(w, f.revokeStatus, answer)
		}
	case "POST /sign-invite":
		if f.adderRefused(w, route) {
			return
		}
		f.signInvite(w, r)
	case "GET /me":
		f.me(w)
	case "GET /members", "POST /member-add", "POST /member-remove":
		f.member(w, r, route)
	case "POST /device-remove":
		var body contractName
		if f.adderRefused(w, route) || !decode(f.t, w, r, &body) {
			return
		}
		if _, ok := f.devices[body.Name]; !ok {
			reply(w, http.StatusNotFound, map[string]any{"error": "no device " + body.Name + " is registered"})
			return
		}
		delete(f.devices, body.Name)
		f.removed = append(f.removed, body.Name)
		reply(w, http.StatusOK, map[string]any{"removed": body.Name})
	case "POST /import":
		var body contractImport
		if decode(f.t, w, r, &body) {
			f.imports = append(f.imports, body)
			reply(w, http.StatusOK, map[string]any{"applied": true, "rev_seq": body.RevSeq, "timestamp_us": body.TimestampUs,
				"revoked_stored": len(body.Revoked), "passes_stored": len(body.Passes)})
		}
	case "POST /devices":
		var body contractDevice
		if !f.adderRefused(w, route) && decode(f.t, w, r, &body) {
			if f.devicesStatus != 0 {
				reply(w, f.devicesStatus, map[string]any{"error": "database is down"})
				return
			}
			f.devices[body.Name] = body.Key
			reply(w, http.StatusOK, map[string]any{"ok": true})
		}
	default:
		reply(w, http.StatusNotFound, map[string]any{"error": "no route " + route})
	}
}

// auth is the fake Supabase Auth: /token without a bearer, and with the session's bearer GET /user and the factor
// routes of supabase/auth internal/api/api.go and mfa.go.
func (f *fakeIssuer) auth(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/auth/v1")
	if path == "/token" {
		f.token(w, r)
		return
	}
	if got := r.Header.Get("Authorization"); got != "Bearer "+f.access {
		f.t.Errorf("%s %s: Authorization %q, want the bearer %q", r.Method, path, got, f.access)
		reply(w, http.StatusUnauthorized, map[string]any{"code": 401, "error_code": "bad_jwt", "msg": "invalid JWT"})
		return
	}
	factorID, action, _ := strings.Cut(strings.TrimPrefix(path, "/factors/"), "/")
	switch {
	case r.Method == http.MethodGet && path == "/user":
		user := map[string]any{"id": testUserID, "aud": "authenticated", "email": testEmail}
		if len(f.factors) > 0 { // `json:"factors,omitempty"`
			user["factors"] = f.factors
		}
		reply(w, http.StatusOK, user)
	case r.Method == http.MethodPost && path == "/factors":
		var body contractEnroll
		if !decode(f.t, w, r, &body) {
			return
		}
		f.enrolls = append(f.enrolls, body)
		for _, factor := range f.factors {
			if factor.FriendlyName == body.FriendlyName {
				reply(w, http.StatusUnprocessableEntity, map[string]any{"code": 422, "error_code": "mfa_factor_name_conflict",
					"msg": fmt.Sprintf("A factor with the friendly name %q for this user already exists", body.FriendlyName)})
				return
			}
		}
		factor := fakeFactor{ID: fakeUUID(len(f.factors) + 1), Status: "unverified", FriendlyName: body.FriendlyName, FactorType: body.FactorType}
		f.factors = append(f.factors, factor)
		reply(w, http.StatusOK, map[string]any{"id": factor.ID, "type": "totp", "friendly_name": factor.FriendlyName,
			"totp": map[string]any{"qr_code": "<svg></svg>", "secret": testTOTPSecret, "uri": testTOTPURI}})
	case r.Method == http.MethodPost && action == "challenge" && f.factor(factorID) != nil:
		var body struct{}
		if !decode(f.t, w, r, &body) {
			return
		}
		id := fakeUUID(100 + len(f.challenges) + 1)
		f.challenges[id] = factorID
		reply(w, http.StatusOK, map[string]any{"id": id, "type": "totp", "expires_at": time.Now().Add(5 * time.Minute).Unix()})
	case r.Method == http.MethodPost && action == "verify" && f.factor(factorID) != nil:
		var body contractVerify
		if !decode(f.t, w, r, &body) {
			return
		}
		if f.challenges[body.ChallengeID] != factorID {
			reply(w, http.StatusUnprocessableEntity, map[string]any{"code": 422, "error_code": "mfa_factor_not_found", "msg": "MFA factor with the provided challenge ID not found"})
			return
		}
		delete(f.challenges, body.ChallengeID)
		if body.Code != f.totpCode {
			reply(w, http.StatusUnprocessableEntity, map[string]any{"code": 422, "error_code": "mfa_verification_failed", "msg": "Invalid TOTP code entered"})
			return
		}
		f.factor(factorID).Status = "verified"
		f.aal = "aal2"
		f.session(w, "access-mfa", "refresh-mfa")
	default:
		reply(w, http.StatusNotFound, map[string]any{"code": 404, "msg": "no such path " + path})
	}
}

func (f *fakeIssuer) factor(id string) *fakeFactor {
	for i := range f.factors {
		if f.factors[i].ID == id {
			return &f.factors[i]
		}
	}
	return nil
}

// session answers Supabase Auth's AccessTokenResponse for a new session of the fake's level, and takes its tokens.
func (f *fakeIssuer) session(w http.ResponseWriter, name, refresh string) {
	f.access, f.refresh = fakeJWT(name, f.aal), refresh
	answer := map[string]any{
		"access_token": f.access, "token_type": "bearer", "expires_in": 3600, "expires_at": time.Now().Add(time.Hour).Unix(),
		"refresh_token": refresh, "user": map[string]any{"id": testUserID, "aud": "authenticated", "email": testEmail},
	}
	if f.noExpiresAt {
		delete(answer, "expires_at")
	}
	reply(w, http.StatusOK, answer)
}

// token is Supabase Auth's POST /auth/v1/token: no Authorization header, the grant in the query. A sign-in (pkce,
// password) starts an aal1 session; a refresh keeps the session's level.
func (f *fakeIssuer) token(w http.ResponseWriter, r *http.Request) {
	if got := r.Header.Get("Authorization"); got != "" {
		f.t.Errorf("the token call carries Authorization %q", got)
	}
	switch r.URL.Query().Get("grant_type") {
	case "pkce":
		var body contractPKCE
		if !decode(f.t, w, r, &body) {
			return
		}
		if body.AuthCode != f.code {
			reply(w, http.StatusNotFound, map[string]any{"code": 404, "error_code": "flow_state_not_found", "msg": "invalid flow state, no valid flow state found"})
			return
		}
		sum := sha256.Sum256([]byte(body.CodeVerifier))
		if f.challenge == "" || wire.B64(sum[:]) != f.challenge {
			f.t.Errorf("the pkce grant: the verifier does not hash to the challenge %q", f.challenge)
			reply(w, http.StatusBadRequest, map[string]any{"code": 400, "error_code": "bad_code_verifier", "msg": "code challenge does not match previously saved code verifier"})
			return
		}
		f.aal = "aal1"
		f.session(w, "access-1", "refresh-1")
	case "password":
		var body contractPassword
		if !decode(f.t, w, r, &body) {
			return
		}
		f.logins = append(f.logins, body)
		if f.password == "" || body.Email != testEmail || body.Password != f.password {
			reply(w, http.StatusBadRequest, map[string]any{"code": 400, "error_code": "invalid_credentials", "msg": "Invalid login credentials"})
			return
		}
		f.aal = "aal1"
		f.session(w, "access-1", "refresh-1")
	case "refresh_token":
		var body contractRefresh
		if !decode(f.t, w, r, &body) {
			return
		}
		if body.RefreshToken != f.refresh {
			reply(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": "Invalid Refresh Token: Refresh Token Not Found"})
			return
		}
		f.session(w, "access-2", "refresh-2")
	default:
		f.t.Errorf("the token call's grant_type is %q", r.URL.Query().Get("grant_type"))
		reply(w, http.StatusBadRequest, map[string]any{"msg": "unsupported_grant_type"})
	}
}

// grantedPass is a pass the fake signed: GET /me lists it as live until it is revoked or expires.
type grantedPass struct {
	exp     float64
	revoked bool
}

// The refusals of handlers.ts passRoute that the CLI prints.
const (
	fakeNoRule      = "you have no rule in this group, so no pass: ask the owner to add you with device-access member add <your email>"
	fakeOutsideRule = "outside your rule; a pass comes only from your rule, so ask the owner to widen it: device-access member add <your email>"
)

// pass grants an admin's pass for its sub and a user's inside the rule (§3.3.2, §3.12.1), and refuses any other with
// the issuer's 403.
func (f *fakeIssuer) pass(w http.ResponseWriter, r *http.Request) {
	var body contractPass
	if !decode(f.t, w, r, &body) {
		return
	}
	if _, err := wire.PublicKey(body.SenderKey); err != nil || len(body.Devices) == 0 || len(body.Kinds) == 0 || body.Days < 1 {
		reply(w, http.StatusBadRequest, map[string]any{"error": "bad input"})
		return
	}
	f.passes = append(f.passes, body)
	if f.passStatus != 0 {
		reply(w, f.passStatus, map[string]any{"message": "the function is not available"})
		return
	}
	if isAllDevices(body.Devices) { // every device registered now (that the rule covers), by name
		body.Devices = nil
		for _, name := range slices.Sorted(maps.Keys(f.devices)) {
			if body.Sub != nil || f.rule == nil || f.rule.covers(name) {
				body.Devices = append(body.Devices, name)
			}
		}
	}
	var sub, via string
	switch {
	case body.Sub != nil:
		sub, via = *body.Sub, "owner"
	case f.grantAtOnce || f.insideRule(body):
		sub, via = f.userSub(body), "rule"
	case f.rule == nil:
		reply(w, http.StatusForbidden, map[string]any{"error": fakeNoRule})
		return
	default:
		refusal := "the device or kind asked: " + fakeOutsideRule
		if f.tamper == "escapes" {
			refusal += testEscape
		}
		reply(w, http.StatusForbidden, map[string]any{"error": refusal})
		return
	}
	token := wire.Token{V: wire.Version, Typ: "token", Sub: sub, SenderKey: body.SenderKey, Kinds: body.Kinds,
		Exp: float64(time.Now().Add(time.Duration(body.Days)*day - f.issuedAgo).Unix())}
	for _, device := range body.Devices {
		key, ok := f.devices[device]
		if !ok {
			reply(w, http.StatusNotFound, map[string]any{"error": "unknown device " + device})
			return
		}
		token.Hosts = append(token.Hosts, wire.HostEntry{Name: device, Key: key})
	}
	jti := make([]byte, 16)
	_, _ = rand.Read(jti)
	token.Jti = hex.EncodeToString(jti)
	answerJti := token.Jti
	switch f.tamper {
	case "jti":
		answerJti = strings.Repeat("0", 32)
	case "sender":
		token.SenderKey = randomKey()
	case "escapes":
		answerJti += testEscape
	}
	blob, err := wire.Sign(f.owner, token)
	if err != nil {
		f.t.Error(err)
	}
	if f.duringPass != nil && body.Sub == nil {
		f.duringPass()
	}
	f.granted[token.Jti] = &grantedPass{exp: token.Exp}
	reply(w, http.StatusOK, map[string]any{"pass": blob, "jti": answerJti, "exp": token.Exp, "sub": sub, "via": via})
}

// insideRule: the caller's rule covers every device and kind of the request, for at most its days (handlers.ts
// outsideRule finds none).
func (f *fakeIssuer) insideRule(body contractPass) bool {
	if f.rule == nil || body.Days > f.rule.MaxDays {
		return false
	}
	for _, device := range body.Devices {
		if !f.rule.covers(device) {
			return false
		}
	}
	for _, kind := range body.Kinds {
		if !slices.Contains(f.rule.Kinds, kind) {
			return false
		}
	}
	return true
}

// adderRefused answers 403 to a caller who is neither the owner nor a member who may add devices (requireAdder).
func (f *fakeIssuer) adderRefused(w http.ResponseWriter, route string) bool {
	if f.admin || (f.rule != nil && f.rule.MayAddDevices) {
		return false
	}
	reply(w, http.StatusForbidden, map[string]any{"error": route + " is for the owner and for the members who may add devices"})
	return true
}

// me is GET /me: the caller's rule, the registered devices it covers, every device for the owner, and the live passes.
func (f *fakeIssuer) me(w http.ResponseWriter) {
	if f.meStatus != 0 {
		reply(w, f.meStatus, map[string]any{"message": "the function is not available"})
		return
	}
	registered, all := []map[string]string{}, []map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(f.devices)) {
		device := map[string]string{"name": name, "node_key": f.devices[name]}
		all = append(all, device)
		if f.rule != nil && f.rule.covers(name) {
			registered = append(registered, device)
		}
	}
	answer := map[string]any{"email": testEmail, "admin": f.admin, "rule": f.rule, "registered": registered}
	if f.admin {
		answer["all_devices"] = all
	}
	if !f.noLive {
		live := []string{}
		for _, jti := range slices.Sorted(maps.Keys(f.granted)) {
			if pass := f.granted[jti]; !pass.revoked && pass.exp > float64(time.Now().Unix()) {
				live = append(live, jti)
			}
		}
		answer["live"] = live
	}
	reply(w, http.StatusOK, answer)
}

// member is GET /members, POST /member-add and POST /member-remove, for the owner only.
func (f *fakeIssuer) member(w http.ResponseWriter, r *http.Request, route string) {
	if !f.admin {
		reply(w, http.StatusForbidden, map[string]any{"error": route + " is for the owner (ISSUER_ADMINS) only"})
		return
	}
	switch route {
	case "/members":
		rows := []map[string]any{}
		emails := make([]string, 0, len(f.members))
		for email := range f.members {
			emails = append(emails, email)
		}
		sort.Strings(emails)
		for _, email := range emails {
			m := f.members[email]
			rows = append(rows, map[string]any{"email": email, "sub": strings.Split(email, "@")[0], "devices": m.Devices,
				"kinds": m.Kinds, "max_days": m.MaxDays, "may_add_devices": m.MayAddDevices})
		}
		reply(w, http.StatusOK, map[string]any{"members": rows})
	case "/member-add":
		var body contractMember
		if !decode(f.t, w, r, &body) {
			return
		}
		f.memberRequests = append(f.memberRequests, body)
		_, existed := f.members[body.Email]
		f.members[body.Email] = body
		outcome := "added"
		if existed {
			outcome = "updated"
		}
		answer := map[string]any{"email": body.Email, "user_id": fakeUUID(7), "user_created": !existed, "rule": outcome,
			"sub": strings.Split(body.Email, "@")[0], "devices": body.Devices, "kinds": body.Kinds, "max_days": body.MaxDays,
			"may_add_devices": body.MayAddDevices, "revoked": f.revokedByAdd}
		if len(f.revokedByAdd) > 0 {
			answer["rev_seq"], answer["timestamp_us"] = 5, int64(1795187811500248)
			answer["results"] = []map[string]any{{"gateway": "https://relay.pkarr.org", "status": 204, "detail": ""}}
		}
		reply(w, http.StatusOK, answer)
	case "/member-remove":
		var body contractEmail
		if !decode(f.t, w, r, &body) {
			return
		}
		_, existed := f.members[body.Email]
		delete(f.members, body.Email)
		answer := map[string]any{"email": body.Email, "rule_deleted": existed, "revoked": f.liveOfMember,
			"devices_removed": []string{}, "owner_passes": []map[string]any{}}
		maps.Copy(answer, f.removeFields)
		if len(f.liveOfMember) > 0 {
			answer["rev_seq"], answer["timestamp_us"] = 4, int64(1795187811500247)
			answer["results"] = []map[string]any{{"gateway": "https://relay.pkarr.org", "status": 204, "detail": ""}}
			answer["read_back"] = []map[string]any{{"gateway": "https://relay.pkarr.org", "timestamp_us": int64(1795187811500247)}}
		}
		status := http.StatusOK
		if f.removeStatus != 0 {
			status = f.removeStatus
		}
		reply(w, status, answer)
	}
}

// userSub is the name in a user's pass: the rule's sub, "anna" unless renamedSub, and "_<agent>" when one is named.
func (f *fakeIssuer) userSub(body contractPass) string {
	sub := "anna"
	if f.renamedSub != "" {
		sub = f.renamedSub
	}
	if body.Agent != nil {
		sub += "_" + *body.Agent
	}
	return sub
}

// signInvite checks what §3.3.6 lists and signs; with joinOnSign a device joins under the invite at once: its
// enrollment record under the invite key and its device record under its node key reach the gateway.
func (f *fakeIssuer) signInvite(w http.ResponseWriter, r *http.Request) {
	var body contractSignInvite
	if !decode(f.t, w, r, &body) {
		return
	}
	invite := body.Invite
	now := float64(time.Now().Unix())
	if invite.V != wire.Version || invite.Typ != "invite" || invite.OwnerKey != wire.B64(f.owner.Public().(ed25519.PublicKey)) ||
		!wire.NamePattern.MatchString(invite.Name) || invite.Exp <= now || invite.Exp > now+7*86400 {
		f.t.Errorf("the invite to sign breaks §3.3.6: %+v", invite)
		reply(w, http.StatusBadRequest, map[string]any{"error": "bad invite"})
		return
	}
	f.invites = append(f.invites, invite)
	if f.tamper == "invite" {
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		invite.InviteSeed = wire.B64(other.Seed())
	}
	blob, err := wire.Sign(f.owner, invite)
	if err != nil {
		f.t.Error(err)
	}
	if f.joinOnSign {
		inviteKey, err := wire.Seed(invite.InviteSeed)
		if err != nil {
			f.t.Errorf("the invite seed: %v", err)
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad invite seed"})
			return
		}
		nodePub, nodeKey, _ := ed25519.GenerateKey(rand.Reader)
		transport, err := keys.Derive(nodeKey.Seed())
		if err != nil {
			f.t.Error(err)
		}
		f.publish(inviteKey, records.EnrollmentEntries(invite.Name, nodePub))
		f.publish(nodeKey, records.DeviceEntries(transport, []string{"wss://relay.test"}, "v-test"))
		f.joined[invite.Name] = wire.B64(nodePub)
	}
	reply(w, http.StatusOK, map[string]any{"blob": blob})
}

func (f *fakeIssuer) publish(key ed25519.PrivateKey, entries []string) {
	f.publishAt(key, entries, time.Now())
}

// publishAt puts a record on the fake gateway with the timestamp at: a record published then.
func (f *fakeIssuer) publishAt(key ed25519.PrivateKey, entries []string, at time.Time) {
	pub := key.Public().(ed25519.PublicKey)
	v, err := pkarr.BuildRecord(pub, entries)
	if err != nil {
		f.t.Error(err)
		return
	}
	packet, err := pkarr.Sign(key, uint64(at.UnixMicro()), v)
	if err != nil {
		f.t.Error(err)
		return
	}
	client := &pkarr.Client{Gateways: []string{f.gateway.URL()}, HTTP: http.DefaultClient}
	if results := client.PutAll(context.Background(), pub, packet); !results[0].OK() {
		f.t.Errorf("the device's record did not reach the gateway: %s", results[0])
	}
}

// decode reads the body strictly: one JSON object of the contract's fields only.
func decode(t *testing.T, w http.ResponseWriter, r *http.Request, out any) bool {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil || decoder.More() {
		t.Errorf("%s %s: the body is not the contract's: %v", r.Method, r.URL.Path, err)
		reply(w, http.StatusBadRequest, map[string]any{"error": "bad body"})
		return false
	}
	return true
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func runMain(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Main(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func randomKey() string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	return wire.B64(pub)
}

// localOwnerItems are the store items of the local mode's owner, which no command reads or writes in issuer mode.
var localOwnerItems = []string{ownerKeyAccount, passesAccount, revocationsAccount}

// plantLocalOwnerItems puts a directory where each account's file would be: a command that reads the item fails, one
// that writes it fails too (its rename over a directory does), and one that deletes it removes the directory. A
// directory, not a file of mode 0: Windows has no such mode, and root reads such a file.
func plantLocalOwnerItems(t *testing.T, store fileStore, accounts []string) {
	t.Helper()
	for _, account := range accounts {
		path, _ := store.path(account)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func checkLocalOwnerItemsUntouched(t *testing.T, store fileStore, accounts []string) {
	t.Helper()
	for _, account := range accounts {
		path, _ := store.path(account)
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			t.Errorf("the local item %s was written or deleted in issuer mode (%v)", account, err)
		}
	}
}

// browserVisit is one request the test's browser sends to the CLI's redirect: the query it adds to the redirect_to URL
// and the status the CLI must answer.
type browserVisit struct {
	query  string
	status int
}

// useTestBrowser stands in for the user's browser: it checks the authorize URL, keeps the code challenge for the fake
// Supabase Auth, and sends the visits, one after the other, to the CLI's listener.
func useTestBrowser(t *testing.T, f *fakeIssuer, wantProvider string, visits ...browserVisit) <-chan struct{} {
	t.Helper()
	port, opener := loginPort, openBrowser
	t.Cleanup(func() { loginPort, openBrowser = port, opener })
	loginPort = 0
	done := make(chan struct{})
	openBrowser = func(target string) error {
		u, err := url.Parse(target)
		if err != nil {
			t.Errorf("the authorize URL %q: %v", target, err)
			close(done)
			return nil
		}
		query := u.Query()
		redirect, err := url.Parse(query.Get("redirect_to"))
		challenge := query.Get("code_challenge")
		if "http://"+u.Host != f.url || u.Path != "/auth/v1/authorize" || len(query) != 4 || query.Get("provider") != wantProvider ||
			query.Get("code_challenge_method") != "s256" || !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(challenge) ||
			err != nil || redirect.Scheme != "http" || redirect.Hostname() != "127.0.0.1" || redirect.Path != "/callback" || redirect.RawQuery != "" {
			t.Errorf("the authorize URL %q is not the one of §3.2.5", target)
		}
		f.with(func() { f.challenge = challenge })
		go func() {
			defer close(done)
			for _, visit := range visits {
				response, err := http.Get(query.Get("redirect_to") + "?" + visit.query)
				if err != nil {
					t.Errorf("the redirect ?%s to the CLI: %v", visit.query, err)
					return
				}
				_ = response.Body.Close()
				if response.StatusCode != visit.status {
					t.Errorf("the CLI answered the redirect ?%s with %d, want %d", visit.query, response.StatusCode, visit.status)
				}
			}
		}()
		return nil
	}
	return done
}

// TestLoginExchangesTheCodeWithThisProcesssVerifier: the browser comes back to 127.0.0.1 with the code, which the CLI
// exchanges with the verifier of the challenge it sent; an account without a second factor keeps its aal1 session, and
// the CLI says that the owner's commands need one.
func TestLoginExchangesTheCodeWithThisProcesssVerifier(t *testing.T) {
	f, store := newIssuerTest(t)
	f.with(func() { f.code = "auth-code-1" })
	done := useTestBrowser(t, f, "google", browserVisit{"code=auth-code-1", http.StatusOK})
	code, _, stderr := runMain("login", "--provider", "google")
	<-done
	if code != 0 || !strings.Contains(stderr, "logged in as "+testEmail+" (aal1)") || !strings.Contains(stderr, f.url+"/auth/v1/authorize?") ||
		!strings.Contains(stderr, "this account has no second factor, so the session is aal1") {
		t.Fatalf("login exit %d: %s", code, stderr)
	}
	session, err := readJSON[issuerSession](store, issuerSessionAccount)
	if err != nil || session.AccessToken != fakeJWT("access-1", "aal1") || session.RefreshToken != "refresh-1" || session.UserID != testUserID ||
		session.Email != testEmail || session.ExpiresAt < time.Now().Add(50*time.Minute).Unix() {
		t.Fatalf("the stored session %+v %v", session, err)
	}
	f.with(func() {
		if !slices.Equal(f.calls, []string{"POST /auth/v1/token?grant_type=pkce", "GET /auth/v1/user"}) {
			t.Errorf("calls %v", f.calls)
		}
	})
	if code, _, stderr := runMain("login", "--provider", "gitlab"); code != 1 || !strings.Contains(stderr, `--provider "gitlab" is not github or google`) {
		t.Fatalf("an unknown provider: exit %d %s", code, stderr)
	}
}

// TestAnExpiredSessionIsRefreshedOnceBeforeTheCall: the refresh token buys a new session, which is stored before the
// call that uses it; a refresh token the server no longer takes is a loud error.
func TestAnExpiredSessionIsRefreshedOnceBeforeTheCall(t *testing.T) {
	f, store := newIssuerTest(t)
	expired := issuerSession{AccessToken: "access-old", RefreshToken: "refresh-1", ExpiresAt: time.Now().Add(-time.Minute).Unix(), UserID: testUserID, Email: testEmail}
	if err := writeJSON(store, issuerSessionAccount, expired); err != nil {
		t.Fatal(err)
	}
	f.with(func() { f.refresh = "refresh-1" })
	for range 2 {
		if code, _, stderr := runMain("member", "list"); code != 0 || !strings.Contains(stderr, "no member yet") {
			t.Fatalf("member list exit %d: %s", code, stderr)
		}
	}
	f.with(func() {
		want := []string{"POST /auth/v1/token?grant_type=refresh_token", "GET /functions/v1/issuer/members", "GET /functions/v1/issuer/members"}
		if !slices.Equal(f.calls, want) {
			t.Errorf("calls %v", f.calls)
		}
	})
	session, err := readJSON[issuerSession](store, issuerSessionAccount)
	if err != nil || session.AccessToken != fakeJWT("access-2", "aal1") || session.RefreshToken != "refresh-2" || session.Email != testEmail {
		t.Fatalf("the refreshed session %+v %v", session, err)
	}
	expired.RefreshToken = "refresh-revoked"
	if err := writeJSON(store, issuerSessionAccount, expired); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runMain("member", "list")
	if code != 1 || !strings.Contains(stderr, "the issuer session expired and its refresh failed (Supabase Auth answered 400 to the refresh_token grant: Invalid Refresh Token: Refresh Token Not Found (invalid_grant)): run device-access login") {
		t.Fatalf("a refused refresh: exit %d %s", code, stderr)
	}
}

// TestTheIssuerTokenStandsInForTheSession: DEVICE_ACCESS_ISSUER_TOKEN is the bearer; no session is read or refreshed.
func TestTheIssuerTokenStandsInForTheSession(t *testing.T) {
	f, _ := newIssuerTest(t)
	t.Setenv(issuerTokenEnv, "ci-token")
	f.with(func() { f.access = "ci-token" })
	if code, _, stderr := runMain("member", "list"); code != 0 {
		t.Fatalf("member list exit %d: %s", code, stderr)
	}
	f.with(func() {
		if !slices.Equal(f.calls, []string{"GET /functions/v1/issuer/members"}) {
			t.Errorf("calls %v", f.calls)
		}
	})
}

// TestARequestOutsideTheRuleIsRefusedAndNothingIsKept is §3.12.1: nothing waits on the owner; the issuer's 403 names
// the member add that widens the rule, request exits 1 with it, and no pass or default user is kept. Inside the rule
// the same request gets the pass for the key made on the first one.
func TestARequestOutsideTheRuleIsRefusedAndNothingIsKept(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	nodeA, nodeB := randomKey(), randomKey()
	f.with(func() {
		f.devices["jetson-1"], f.devices["pi-2"] = nodeA, nodeB
		f.rule = &ruleAnswer{Sub: "anna", Devices: []string{"jetson-1"}, Kinds: []string{"info", "exec"}, MaxDays: 2}
	})
	args := []string{"request", "jetson-1,pi-2", "--kinds", "info,exec", "--days", "3", "--agent", "claude"}
	code, stdout, stderr := runMain(args...)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "the issuer answered 403 to POST /pass: the device or kind asked: "+fakeOutsideRule) {
		t.Fatalf("request outside the rule: exit %d %q %s", code, stdout, stderr)
	}
	seed, found, err := store.Read(requestKeyAccount("claude"))
	if err != nil || !found {
		t.Fatalf("no request key for claude: %v", err)
	}
	for _, account := range []string{defaultSenderAccount, senderAccount("anna_claude"), renewalAccount("anna_claude")} {
		if _, found, _ := store.Read(account); found {
			t.Fatalf("a refused request kept %s", account)
		}
	}
	f.with(func() { f.rule.Devices, f.rule.MaxDays = []string{"*"}, 3 }) // the owner widened the rule
	code, stdout, stderr = runMain(args...)
	if code != 0 || !strings.HasPrefix(stdout, "pass of anna_claude: jti ") || !strings.Contains(stderr, "it is the default user now") {
		t.Fatalf("request inside the widened rule: exit %d %q %s", code, stdout, stderr)
	}
	key, err := wire.Seed(seed)
	if err != nil {
		t.Fatal(err)
	}
	f.with(func() {
		if len(f.passes) != 2 || f.passes[0].SenderKey != wire.B64(key.Public().(ed25519.PublicKey)) || f.passes[1].SenderKey != f.passes[0].SenderKey ||
			f.passes[0].Sub != nil || f.passes[0].Agent == nil || *f.passes[0].Agent != "claude" || f.passes[0].Days != 3 {
			t.Errorf("the bodies of POST /pass: %+v", f.passes)
		}
	})
	id, err := loadIdentity(store, "")
	if err != nil || id.name != "anna_claude" || !id.key.Equal(key) || !slices.Equal(id.token.Kinds, []string{"info", "exec"}) ||
		!slices.Equal(id.token.Hosts, []wire.HostEntry{{Name: "jetson-1", Key: nodeA}, {Name: "pi-2", Key: nodeB}}) {
		t.Fatalf("the kept user %+v %v", id.token, err)
	}
	if code, _, stderr := runMain("request", "jetson-1", "--days", "31"); code != 1 || !strings.Contains(stderr, "--days 31 is not a whole number from 1 to 30") {
		t.Fatalf("--days 31: exit %d %s", code, stderr)
	}
}

// TestARequestInsideTheRuleIsKeptAsTheDefaultUserWithOneKeyPerAgent: the defaults (--kinds info, --days 1, no agent),
// the same key on the next request, another key for another agent name.
func TestARequestInsideTheRuleIsKeptAsTheDefaultUserWithOneKeyPerAgent(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.grantAtOnce, f.devices["jetson-1"] = true, randomKey() })
	for _, args := range [][]string{{"request", "jetson-1"}, {"request", "jetson-1"}, {"request", "jetson-1", "--agent", "codex"}} {
		if code, stdout, stderr := runMain(args...); code != 0 || !strings.HasPrefix(stdout, "pass of anna") {
			t.Fatalf("%v exit %d: %q %s", args, code, stdout, stderr)
		}
	}
	var passes []contractPass
	f.with(func() { passes = f.passes })
	if len(passes) != 3 || !slices.Equal(passes[0].Kinds, []string{"info"}) || passes[0].Days != 1 || passes[0].Agent != nil || passes[0].Sub != nil ||
		passes[1].SenderKey != passes[0].SenderKey || passes[2].SenderKey == passes[0].SenderKey || passes[2].Agent == nil || *passes[2].Agent != "codex" {
		t.Fatalf("the bodies of POST /pass: %+v", passes)
	}
	if name, _, _ := store.Read(defaultSenderAccount); name != "anna_codex" {
		t.Fatalf("the default user is %q", name)
	}
	for name, senderKey := range map[string]string{"anna": passes[0].SenderKey, "anna_codex": passes[2].SenderKey} {
		id, err := loadIdentity(store, name)
		if err != nil || id.token.SenderKey != senderKey || id.token.Exp > float64(time.Now().Add(day+time.Minute).Unix()) {
			t.Fatalf("%s: %+v %v", name, id.token, err)
		}
	}
}

// TestIssuerModeAddHasTheIssuerSignTheInviteAndRegistersTheDevice: the invite names the issuer's owner key and is
// signed there; the invite key is made here; the device that joined is pinned and registered; the local owner items
// are never touched.
func TestIssuerModeAddHasTheIssuerSignTheInviteAndRegistersTheDevice(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	plantLocalOwnerItems(t, store, localOwnerItems)
	f.with(func() { f.joinOnSign = true })
	code, stdout, stderr := runMain("add", "jetson-1", "--wait", "1m")
	ownerKey := wire.B64(f.owner.Public().(ed25519.PublicKey))
	if code != 0 || !strings.Contains(stdout, "| sudo ./d join") || !strings.Contains(stderr, "which must be yours: "+ownerKey) || !strings.Contains(stderr, "jetson-1 is ready") {
		t.Fatalf("add exit %d: %s %s", code, stdout, stderr)
	}
	var joined, registered string
	f.with(func() {
		joined, registered = f.joined["jetson-1"], f.devices["jetson-1"]
		owned := 0
		for _, call := range f.calls {
			if call == "GET /functions/v1/issuer/owner-key" {
				owned++
			}
		}
		if owned != 1 || len(f.invites) != 1 || f.invites[0].Name != "jetson-1" || !slices.Contains(f.calls, "POST /functions/v1/issuer/devices") {
			t.Errorf("calls %v, invites %+v", f.calls, f.invites)
		}
	})
	if joined == "" || registered != joined {
		t.Fatalf("registered %q, the device that joined has %q", registered, joined)
	}
	pins, err := openKnownDevicesForTest(t).pinned()
	if err != nil || pins["jetson-1"] != joined {
		t.Fatalf("pins %v %v", pins, err)
	}
	for _, account := range []string{inviteAccount("jetson-1"), shortCodeAccount("jetson-1")} {
		if _, found, _ := store.Read(account); found {
			t.Errorf("%s is still in the store", account)
		}
	}
	checkLocalOwnerItemsUntouched(t, store, localOwnerItems)
}

// TestIssuerModeEnrollRegistersADeviceThatAddCouldNot: when the issuer does not take the device, the invite is kept,
// and enroll registers the pinned key.
func TestIssuerModeEnrollRegistersADeviceThatAddCouldNot(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	plantLocalOwnerItems(t, store, localOwnerItems)
	f.with(func() { f.joinOnSign, f.devicesStatus = true, http.StatusInternalServerError })
	code, _, stderr := runMain("add", "jetson-2", "--wait", "1m")
	if code != 1 || !strings.Contains(stderr, "but the issuer did not register it: the issuer answered 500 to POST /devices: database is down; the invite is kept: run device-access enroll jetson-2") {
		t.Fatalf("add exit %d: %s", code, stderr)
	}
	if _, found, _ := store.Read(inviteAccount("jetson-2")); !found {
		t.Fatal("the invite was used up before the issuer registered the device")
	}
	f.with(func() { f.devicesStatus = 0 })
	if code, _, stderr := runMain("enroll", "jetson-2"); code != 0 || !strings.Contains(stderr, "registered jetson-2 in the issuer") {
		t.Fatalf("enroll exit %d: %s", code, stderr)
	}
	f.with(func() {
		if f.devices["jetson-2"] == "" || f.devices["jetson-2"] != f.joined["jetson-2"] {
			t.Errorf("registered %q, joined %q", f.devices["jetson-2"], f.joined["jetson-2"])
		}
	})
	if _, found, _ := store.Read(inviteAccount("jetson-2")); found {
		t.Fatal("the invite is still open after enroll")
	}
	checkLocalOwnerItemsUntouched(t, store, localOwnerItems)
}

// TestIssuerModePassHasTheIssuerSignForTheNamedUser: the sender key is made here and only its public half is sent,
// with "sub"; the bundle printed is the one `use` takes; the issuer's 404 is the CLI's error.
func TestIssuerModePassHasTheIssuerSignForTheNamedUser(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	plantLocalOwnerItems(t, store, localOwnerItems)
	node := randomKey()
	f.with(func() { f.devices["jetson-1"] = node })
	code, stdout, stderr := runMain("pass", "bob", "--devices", "jetson-1", "--kinds", "info", "--days", "2")
	if code != 0 || !strings.Contains(stderr, "the line above is the bundle of bob") {
		t.Fatalf("pass exit %d: %s", code, stderr)
	}
	id, err := identityFromBundle(stdout, "stdout")
	if err != nil || id.name != "bob" || !slices.Equal(id.token.Hosts, []wire.HostEntry{{Name: "jetson-1", Key: node}}) {
		t.Fatalf("the bundle: %+v %v", id.token, err)
	}
	if err := wire.Open(f.owner.Public().(ed25519.PublicKey), id.pass, &wire.Token{}); err != nil {
		t.Fatal("the pass is not signed by the issuer's owner key")
	}
	f.with(func() {
		body := f.passes[0]
		if len(f.passes) != 1 || body.Sub == nil || *body.Sub != "bob" || body.Agent != nil || body.Days != 2 || !slices.Equal(body.Kinds, []string{"info"}) ||
			!slices.Equal(body.Devices, []string{"jetson-1"}) || body.SenderKey != wire.B64(id.key.Public().(ed25519.PublicKey)) {
			t.Errorf("the body of POST /pass: %+v", f.passes)
		}
	})
	if code, _, stderr := runMain("pass", "bob", "--devices", "nope"); code != 1 || !strings.Contains(stderr, "the issuer answered 404 to POST /pass: unknown device nope") {
		t.Fatalf("an unknown device: exit %d %s", code, stderr)
	}
	for _, days := range []string{"0", "31", "106752"} {
		if code, _, stderr := runMain("pass", "bob", "--devices", "jetson-1", "--days", days); code != 1 || !strings.Contains(stderr, "--days "+days+" is not a whole number from 1 to 30") {
			t.Fatalf("--days %s: exit %d %s", days, code, stderr)
		}
	}
	checkLocalOwnerItemsUntouched(t, store, localOwnerItems)
}

// TestIssuerModeRevokePrintsEachGatewayAndExits1WhenNoneTookIt, and init refuses: the owner key is in the issuer.
func TestIssuerModeRevokePrintsEachGatewayAndExits1WhenNoneTookIt(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	plantLocalOwnerItems(t, store, localOwnerItems)
	jti := strings.Repeat("e", 32)
	code, stdout, stderr := runMain("revoke", jti)
	if code != 0 || stdout != "https://pkarr.pubky.app  503  unavailable\nhttps://relay.pkarr.org  204  \n" || !strings.Contains(stderr, "revoked "+jti+"; the issuer published owner record rev_seq 3") {
		t.Fatalf("revoke exit %d: %q %s", code, stdout, stderr)
	}
	f.with(func() { f.revokeStatus = http.StatusBadGateway })
	code, stdout, stderr = runMain("revoke", jti)
	if code != 1 || stdout != "https://pkarr.pubky.app  503  unavailable\n" || !strings.Contains(stderr, "published but not read back: no gateway serves timestamp 1795187811500246; rev_seq 3 is stored: revoke "+jti+" again to publish it") || strings.Contains(stderr, "no gateway took") || strings.Contains(stderr, "\x1b") {
		t.Fatalf("revoke on 502 exit %d: %q %s", code, stdout, stderr)
	}
	if code, _, stderr := runMain("init"); code != 1 || !strings.Contains(stderr, "the owner key lives in the issuer") {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	// A jti the issuer does not know is not this issuer's: the error says which issuer was asked (the kept link's).
	f.with(func() { f.revokeStatus = http.StatusNotFound })
	code, _, stderr = runMain("revoke", jti)
	if code != 1 || !strings.Contains(stderr, "is not a pass this issuer granted or imported; that is the issuer "+f.url+" (from DEVICE_ACCESS_ISSUER), which knows only the passes it granted or imported") {
		t.Fatalf("revoke of an unknown jti: exit %d %s", code, stderr)
	}
	f.with(func() {
		if !slices.Equal(f.calls, []string{"POST /functions/v1/issuer/revoke", "POST /functions/v1/issuer/revoke", "POST /functions/v1/issuer/revoke"}) {
			t.Errorf("calls %v", f.calls)
		}
	})
	checkLocalOwnerItemsUntouched(t, store, localOwnerItems)
}

// TestAnIssuerErrorReachesTheTerminalWithoutItsEscapes: the error text of a 4xx answer is shown without its control
// characters, so an OSC 52 sequence in it cannot write to the clipboard.
func TestAnIssuerErrorReachesTheTerminalWithoutItsEscapes(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() {
		f.tamper, f.devices["jetson-1"] = "escapes", randomKey()
		f.rule = &ruleAnswer{Sub: "anna", Devices: []string{"pi-2"}, Kinds: []string{"info"}, MaxDays: 1}
	})
	code, _, stderr := runMain("request", "jetson-1")
	if code != 1 || !strings.Contains(stderr, fakeOutsideRule+"]52;c;aGVsbG8=") || strings.ContainsAny(stderr, "\x1b\x07") {
		t.Fatalf("request exit %d: %q", code, stderr)
	}
}

// TestTheIssuersIDsReachTheTerminalWithoutTheirEscapes: the jti an answer names is shown without its control characters.
func TestTheIssuersIDsReachTheTerminalWithoutTheirEscapes(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	shown := "]52;c;aGVsbG8="
	f.with(func() { f.tamper, f.grantAtOnce, f.devices["jetson-1"] = "escapes", true, randomKey() })
	code, _, stderr := runMain("request", "jetson-1")
	if code != 1 || !regexp.MustCompile(`the issuer's answer names the pass [0-9a-f]{32}`+regexp.QuoteMeta(shown)+`, but the pass it holds is [0-9a-f]{32}`).MatchString(stderr) || strings.ContainsAny(stderr, "\x1b\x07") {
		t.Fatalf("an answer naming another jti: exit %d %q", code, stderr)
	}
}

// TestTheCLITakesOnlyThePassAndTheInviteItAskedFor: an issuer that signs another invite seed, names another pass than
// it signed, or signs a pass for another key is refused before anything is published or kept.
func TestTheCLITakesOnlyThePassAndTheInviteItAskedFor(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.tamper, f.grantAtOnce, f.devices["jetson-1"] = "invite", true, randomKey() })
	if code, _, stderr := runMain("add", "jetson-3", "--wait", "1m"); code != 1 || !strings.Contains(stderr, "the blob the issuer signed is not this invite under the owner key it serves; nothing was published") {
		t.Fatalf("add with a swapped invite seed: exit %d %s", code, stderr)
	}
	if held := f.gateway.Held(); len(held) != 0 {
		t.Fatalf("add published %v", held)
	}
	for tamper, want := range map[string]string{"jti": "the issuer's answer names the pass 00000000000000000000000000000000", "sender": "hold the pass of \"anna\" or another seed"} {
		f.with(func() { f.tamper = tamper })
		if code, _, stderr := runMain("request", "jetson-1"); code != 1 || !strings.Contains(stderr, want) {
			t.Fatalf("%s: exit %d %s", tamper, code, stderr)
		}
	}
	if _, found, _ := store.Read(defaultSenderAccount); found {
		t.Fatal("a refused pass was kept")
	}
}

// TestTheIssuerModeFailsLoudWithoutItsKeyAURLOrALogin: nothing reaches the issuer.
func TestTheIssuerModeFailsLoudWithoutItsKeyAURLOrALogin(t *testing.T) {
	f, _ := newIssuerTest(t)
	t.Setenv(issuerKeyEnv, "")
	for _, args := range [][]string{{"request", "jetson-1"}, {"pass", "bob", "--devices", "jetson-1"}, {"status"}} {
		if code, _, stderr := runMain(args...); code != 1 || !strings.Contains(stderr, "DEVICE_ACCESS_ISSUER is set, but DEVICE_ACCESS_ISSUER_KEY is not") {
			t.Fatalf("%v exit %d: %s", args, code, stderr)
		}
	}
	t.Setenv(issuerKeyEnv, testAPIKey)
	t.Setenv(issuerEnv, "http://issuer.example.com")
	if code, _, stderr := runMain("member", "list"); code != 1 || !strings.Contains(stderr, "is not the project URL") {
		t.Fatalf("an http:// issuer off the loopback: exit %d %s", code, stderr)
	}
	t.Setenv(issuerEnv, f.url)
	if code, _, stderr := runMain("member", "list"); code != 1 || !strings.Contains(stderr, "not logged in to the issuer") {
		t.Fatalf("no session: exit %d %s", code, stderr)
	}
	f.with(func() {
		if len(f.calls) != 0 {
			t.Errorf("calls %v", f.calls)
		}
	})
}

// TestTheLocalModeKeepsTheOwnerKeyAndIgnoresTheIssuerVariables: without DEVICE_ACCESS_ISSUER, init, pass and revoke
// use the local owner key, passes and revocations as before; the issuer's commands say they need it; logout works.
func TestTheLocalModeKeepsTheOwnerKeyAndIgnoresTheIssuerVariables(t *testing.T) {
	f, store := newIssuerTest(t)
	t.Setenv(issuerEnv, "")
	t.Setenv(issuerTokenEnv, "ignored-token")
	if code, _, stderr := runMain("init"); code != 0 || !strings.Contains(stderr, "owner key created in "+store.dir) {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	known := openKnownDevicesForTest(t)
	if err := known.pin("jetson-1", randomKey()); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runMain("pass", "alice", "--devices", "jetson-1", "--kinds", "info", "--days", "1")
	if code != 0 {
		t.Fatalf("pass exit %d: %s", code, stderr)
	}
	id, err := identityFromBundle(stdout, "stdout")
	if err != nil {
		t.Fatal(err)
	}
	seed, _, _ := store.Read(ownerKeyAccount)
	ownerKey, err := wire.Seed(seed)
	if err != nil || wire.Open(ownerKey.Public().(ed25519.PublicKey), id.pass, &wire.Token{}) != nil {
		t.Fatalf("the pass is not signed by the local owner key: %v", err)
	}
	if code, _, stderr := runMain("revoke", id.token.Jti); code != 0 || !strings.Contains(stderr, "owner record rev_seq 1") {
		t.Fatalf("revoke exit %d: %s", code, stderr)
	}
	state, err := readJSON[revocations](store, revocationsAccount)
	if err != nil || state.RevSeq != 1 || state.Revoked[id.token.Jti] != id.token.Exp {
		t.Fatalf("revocations %+v %v", state, err)
	}
	// Finding 2: --days is 1 to 30 in the local mode too, checked before anything is signed; 30 days is an exp 30 days
	// ahead, in seconds (a time.Duration of 106752 days and more overflowed to an exp in 1989).
	for _, days := range []string{"0", "31", "106752"} {
		if code, _, stderr := runMain("pass", "alice", "--devices", "jetson-1", "--days", days); code != 1 || !strings.Contains(stderr, "--days "+days+" is not a whole number from 1 to 30") {
			t.Fatalf("pass --days %s exit %d: %s", days, code, stderr)
		}
	}
	code, stdout, stderr = runMain("pass", "alice", "--devices", "jetson-1", "--days", "30")
	month, err := identityFromBundle(stdout, "stdout")
	if want := float64(time.Now().Add(30 * day).Unix()); code != 0 || err != nil || month.token.Exp < want-60 || month.token.Exp > want+60 {
		t.Fatalf("pass --days 30 exit %d: %s; exp %v, want about %v (%v)", code, stderr, month.token.Exp, want, err)
	}
	// Finding 13: a pass that expired over a day ago is not listed any more: its revoke is refused as an unknown one,
	// and nothing is stored or published.
	old := strings.Repeat("0", 31) + "1"
	ledger, _ := readJSON[map[string]float64](store, passesAccount)
	ledger[old] = float64(time.Now().Add(-2 * day).Unix())
	if err := writeJSON(store, passesAccount, ledger); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runMain("revoke", old); code != 1 || !strings.Contains(stderr, old+" is not a pass this owner granted, or it expired over a day ago") {
		t.Fatalf("revoke of a pass expired two days ago: exit %d %s", code, stderr)
	}
	if after, _ := readJSON[revocations](store, revocationsAccount); after.RevSeq != 1 {
		t.Fatalf("a refused revoke stored rev_seq %d", after.RevSeq)
	}
	for _, args := range [][]string{{"login"}, {"login", "--password"}, {"mfa", "enroll"}, {"import"}, {"request", "jetson-1"}, {"member", "list"}} {
		command := args[0]
		if command == "mfa" {
			command = "mfa enroll"
		}
		if code, _, stderr := runMain(args...); code != 1 || !strings.Contains(stderr, command+" works only in the issuer mode") {
			t.Fatalf("%v exit %d: %s", args, code, stderr)
		}
	}
	if code, _, stderr := runMain("logout"); code != 0 || !strings.Contains(stderr, "deleted the issuer session") {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	f.with(func() {
		if len(f.calls) != 0 {
			t.Errorf("the local mode called the issuer: %v", f.calls)
		}
	})
}

func openKnownDevicesForTest(t *testing.T) knownDevices {
	t.Helper()
	known, err := openKnownDevices()
	if err != nil {
		t.Fatal(err)
	}
	return known
}
