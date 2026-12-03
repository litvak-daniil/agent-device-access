package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/litvak-daniil/agent-device-access/hub"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	testKey      = "sb_publishable_test"
	testEmail    = "alice@example.invalid"
	testPassword = "correct horse battery staple"
	testUserID   = "0b6c5f5e-1c2d-4e3f-8a9b-0c1d2e3f4a5b"
	testFactorID = "6f1e2d3c-4b5a-4968-8776-655443322110"
	testTOTPCode = "123456"
	testDevice   = "jetson-1"
)

// fakeHub is the hub over httptest: Auth, PostgREST, the function and Realtime. Auth takes testPassword for any email
// and makes access tokens "access-<n>"; the function and PostgREST take only those.
type fakeHub struct {
	t     *testing.T
	url   string
	owner ed25519.PrivateKey
	node  ed25519.PrivateKey // the device's node key

	mu        sync.Mutex
	calls     []string          // "<method> <path>?<query>"
	bodies    map[string]string // the last body of each "<method> <path>"
	tokens    map[string]string // access token -> email
	refreshes map[string]string // refresh token -> email
	sessions  int
	life      time.Duration               // of an access token
	factor    bool                        // the user has a verified TOTP factor
	replies   map[string]fakeReply        // a function route's reply instead of its own
	down      map[string]int              // "<method> <path>": answer this many calls 503
	me        string                      // GET /me's reply
	orders    map[string]*fakeOrder       // by order id
	orderLife time.Duration               // exp - issued_at
	skew      time.Duration               // the hub's clock minus the local one
	onOrder   func(f *fakeHub, id string) // the device, after the order is in its table and before /order answers
	subscribe bool                        // Realtime says "Subscribed to PostgreSQL" after the join reply
	noSocket  bool                        // Realtime answers every websocket with 503
	sockets   []*websocket.Conn
	topic     string
	joined    chan string // the binding's filter of each join
}

type fakeReply struct {
	status int
	body   string
}

type fakeOrder struct {
	status, signed, answer string
}

func newFakeHub(t *testing.T) *fakeHub {
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	_, node, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeHub{t: t, owner: owner, node: node, bodies: map[string]string{}, tokens: map[string]string{},
		refreshes: map[string]string{}, life: time.Hour, replies: map[string]fakeReply{}, down: map[string]int{}, orders: map[string]*fakeOrder{},
		orderLife: 300 * time.Second, subscribe: true, joined: make(chan string, 10)}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	t.Cleanup(f.closeSockets)
	f.url = server.URL
	t.Setenv("DEVICE_ACCESS_STORE", "file")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(hubEnv, f.url+"#"+testKey)
	t.Setenv(emailEnv, "")
	t.Setenv(passwordEnv, "")
	return f
}

func (f *fakeHub) with(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fakeHub) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

const rowReads = "GET /rest/v1/hub_orders?"

func (f *fakeHub) waitCount(prefix string, n int) {
	deadline := time.Now().Add(5 * time.Second)
	for f.count(prefix) < n {
		if time.Now().After(deadline) {
			f.t.Errorf("fewer than %d calls %q within 5 s", n, prefix)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *fakeHub) count(prefix string) int {
	n := 0
	for _, call := range f.called() {
		if strings.HasPrefix(call, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeHub) body(call string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bodies[call]
}

// loggedIn keeps a session of testEmail in the store, as login would.
func (f *fakeHub) loggedIn(t *testing.T) {
	t.Helper()
	store, err := openStore()
	if err != nil {
		t.Fatal(err)
	}
	var s hub.Session
	f.with(func() { s = f.newSession(testEmail, "aal1") })
	if err := writeJSON(store, sessionAccount, keptSession{Hub: f.url, Session: s}); err != nil {
		t.Fatal(err)
	}
}

// newSession is called with f.mu held.
func (f *fakeHub) newSession(email, aal string) hub.Session {
	f.sessions++
	access := fmt.Sprintf("access-%d-%s", f.sessions, aal)
	f.tokens[access] = email
	f.refreshes["refresh-"+access] = email
	return hub.Session{AccessToken: access, RefreshToken: "refresh-" + access, ExpiresAt: time.Now().Add(f.life).Unix(), UserID: testUserID, Email: email}
}

func sessionJSON(s hub.Session) string {
	return fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"expires_at":%d,"user":{"id":%q,"email":%q}}`,
		s.AccessToken, s.RefreshToken, s.ExpiresAt, s.UserID, s.Email)
}

func (f *fakeHub) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/realtime/v1/websocket" {
		f.realtime(w, r)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	call := r.Method + " " + r.URL.Path
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call+"?"+r.URL.RawQuery)
	f.bodies[call] = string(raw)
	if f.down[call] > 0 {
		f.down[call]--
		reply(w, http.StatusServiceUnavailable, `{"message":"upstream unavailable"}`)
		return
	}
	if r.Header.Get("apikey") != testKey {
		reply(w, http.StatusUnauthorized, `{"message":"no apikey"}`)
		return
	}
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	email, known := f.tokens[token]
	switch {
	case strings.HasPrefix(r.URL.Path, "/auth/v1/"):
		f.auth(w, r, body, email, known)
	case !known:
		reply(w, http.StatusUnauthorized, `{"error":"the access token is not valid or has expired: log in again"}`)
	case strings.HasPrefix(r.URL.Path, "/rest/v1/"):
		f.rest(w, r, body)
	case strings.HasPrefix(r.URL.Path, "/functions/v1/hub/"):
		route := strings.TrimPrefix(r.URL.Path, "/functions/v1/hub")
		if canned, found := f.replies[route]; found {
			reply(w, canned.status, canned.body)
			return
		}
		f.function(w, route, body)
	default:
		http.NotFound(w, r)
	}
}

func reply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func text(body map[string]any, key string) string {
	value, _ := body[key].(string)
	return value
}

func (f *fakeHub) auth(w http.ResponseWriter, r *http.Request, body map[string]any, email string, known bool) {
	path := strings.TrimPrefix(r.URL.Path, "/auth/v1")
	switch {
	case path == "/token" && r.URL.Query().Get("grant_type") == "password":
		if text(body, "password") != testPassword {
			reply(w, http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Invalid login credentials"}`)
			return
		}
		reply(w, http.StatusOK, sessionJSON(f.newSession(text(body, "email"), "aal1")))
	case path == "/token" && r.URL.Query().Get("grant_type") == "refresh_token":
		owner, found := f.refreshes[text(body, "refresh_token")]
		if !found {
			reply(w, http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Invalid Refresh Token: Refresh Token Not Found"}`)
			return
		}
		delete(f.refreshes, text(body, "refresh_token"))
		reply(w, http.StatusOK, sessionJSON(f.newSession(owner, "aal1")))
	case path == "/token" && r.URL.Query().Get("grant_type") == "pkce":
		if text(body, "auth_code") != "auth-code-1" || len(text(body, "code_verifier")) != 43 {
			reply(w, http.StatusNotFound, `{"error":"invalid flow state, no valid flow state found"}`)
			return
		}
		reply(w, http.StatusOK, sessionJSON(f.newSession(testEmail, "aal1")))
	case !known:
		reply(w, http.StatusUnauthorized, `{"msg":"invalid JWT"}`)
	case path == "/user":
		factors := "[]"
		if f.factor {
			factors = `[{"id":"` + testFactorID + `","status":"verified","friendly_name":"phone","factor_type":"totp"}]`
		}
		reply(w, http.StatusOK, `{"id":"`+testUserID+`","email":"`+email+`","factors":`+factors+`}`)
	case path == "/factors":
		reply(w, http.StatusOK, `{"id":"`+testFactorID+`","type":"totp","totp":{"secret":"JBSWY3DPEHPK3PXP","uri":"otpauth://totp/device-access:alice?secret=JBSWY3DPEHPK3PXP"}}`)
	case path == "/factors/"+testFactorID+"/challenge":
		reply(w, http.StatusOK, `{"id":"7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d","type":"totp"}`)
	case path == "/factors/"+testFactorID+"/verify":
		if text(body, "code") != testTOTPCode {
			reply(w, http.StatusUnprocessableEntity, `{"msg":"Invalid TOTP code entered"}`)
			return
		}
		reply(w, http.StatusOK, sessionJSON(f.newSession(email, "aal2")))
	case path == "/logout":
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeHub) rest(w http.ResponseWriter, r *http.Request, body map[string]any) {
	id := strings.TrimPrefix(r.URL.Query().Get("order_id"), "eq.")
	order := f.orders[id]
	switch {
	case r.URL.Path == "/rest/v1/hub_orders" && order == nil:
		reply(w, http.StatusOK, `[]`)
	case r.URL.Path == "/rest/v1/hub_orders":
		reply(w, http.StatusOK, fmt.Sprintf(`[{"status":%q,"signed":%q}]`, order.status, order.signed))
	case r.URL.Path == "/rest/v1/hub_answers" && (order == nil || order.answer == ""):
		reply(w, http.StatusOK, `[]`)
	case r.URL.Path == "/rest/v1/hub_answers":
		reply(w, http.StatusOK, fmt.Sprintf(`[{"signed":%q}]`, order.answer))
	case r.URL.Path == "/rest/v1/rpc/order_ring":
		if order = f.orders[text(body, "p_order_id")]; order == nil {
			reply(w, http.StatusBadRequest, `{"code":"P0001","message":"not your order"}`)
			return
		}
		reply(w, http.StatusOK, fmt.Sprintf("%q", order.status))
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeHub) function(w http.ResponseWriter, route string, body map[string]any) {
	switch route {
	case "/order":
		raw := make([]byte, 16)
		_, _ = rand.Read(raw)
		id := hex.EncodeToString(raw)
		args, _ := json.Marshal(body["args"])
		var argsMap map[string]json.RawMessage
		_ = json.Unmarshal(args, &argsMap)
		now := float64(time.Now().Add(f.skew).UnixMilli()) / 1000
		sub := "alice"
		if agent := text(body, "agent"); agent != "" {
			sub += "/" + agent
		}
		order := wire.Order{V: wire.Version, Typ: "order", OrderID: id, Sub: sub, Host: text(body, "device"), HostKey: f.nodeKey(),
			Kind: text(body, "kind"), Args: argsMap, IssuedAt: now, Exp: now + f.orderLife.Seconds()}
		signed, _ := wire.Sign(f.owner, order)
		f.orders[id] = &fakeOrder{status: "new", signed: signed}
		if f.onOrder != nil {
			f.mu.Unlock()
			f.onOrder(f, id)
			f.mu.Lock()
		}
		reply(w, http.StatusOK, fmt.Sprintf(`{"order_id":%q,"exp":%v,"host_key":%q,"last_seen":1764756000.25}`, id, order.Exp, order.HostKey))
	case "/me":
		reply(w, http.StatusOK, f.me)
	case "/devices/add":
		kinds, _ := body["kinds"].([]any)
		invite := wire.Invite{V: wire.Version, Typ: "invite", Name: text(body, "name"), OwnerKey: wire.B64(f.owner.Public().(ed25519.PublicKey)),
			Hub: text(body, "hub"), HubKey: text(body, "hub_key"), Token: wire.B64(make([]byte, 32)), Exp: float64(time.Now().Add(time.Hour).Unix())}
		for _, kind := range kinds {
			invite.Kinds = append(invite.Kinds, kind.(string))
		}
		signed, _ := wire.Sign(f.owner, invite)
		reply(w, http.StatusOK, fmt.Sprintf(`{"invite":%q,"exp":%v}`, signed, invite.Exp))
	case "/devices/remove":
		reply(w, http.StatusOK, fmt.Sprintf(`{"removed":%q}`, text(body, "name")))
	case "/members/add":
		password := ""
		if _, given := body["password"]; !given {
			password = `,"password":"generated-password-1"`
		}
		reply(w, http.StatusOK, fmt.Sprintf(`{"user_id":%q,"email":%q,"name":%q%s}`, testUserID, text(body, "email"), text(body, "name"), password))
	case "/members/remove":
		reply(w, http.StatusOK, fmt.Sprintf(`{"removed":%q}`, text(body, "email")))
	case "/members":
		reply(w, http.StatusOK, `[{"email":"bot@example.invalid","name":"bot","devices":["*"],"kinds":["info"],"added_at":1764756000}]`)
	default:
		reply(w, http.StatusNotFound, `{"error":"no route"}`)
	}
}

func (f *fakeHub) nodeKey() string { return wire.B64(f.node.Public().(ed25519.PublicKey)) }

// The device's side of an order: each step changes the row as node_take and node_answer would.

func (f *fakeHub) setStatus(id, status string) {
	f.with(func() { f.orders[id].status = status })
}

// answer signs the answer to order id with key, and sets the order answered.
func (f *fakeHub) answer(id string, key ed25519.PrivateKey, answer wire.Answer) {
	answer.V, answer.Typ, answer.OrderID, answer.Host = wire.Version, "answer", id, testDevice
	signed, err := wire.Sign(key, answer)
	if err != nil || len(signed) > wire.MaxAnswerBytes {
		f.t.Errorf("node_answer refuses this answer of %d bytes (%v)", len(signed), err)
	}
	f.with(func() {
		f.orders[id].answer = signed
		f.orders[id].status = "answered"
	})
}

func accepted(output string, code int) wire.Answer {
	sender := "alice"
	return wire.Answer{Decision: "accepted", Sender: &sender, Output: output, ExitCode: &code}
}

// realtime is a Phoenix server: it answers the join and heartbeats, and change sends an UPDATE of an order's row.
func (f *fakeHub) realtime(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	down := f.noSocket
	f.mu.Unlock()
	if down {
		http.Error(w, "realtime is down", http.StatusServiceUnavailable)
		return
	}
	if r.URL.Query().Get("apikey") != testKey {
		http.Error(w, "no apikey", http.StatusUnauthorized)
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(1 << 20)
	for {
		_, data, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		var frame struct {
			Topic   string `json:"topic"`
			Event   string `json:"event"`
			Ref     string `json:"ref"`
			Payload struct {
				AccessToken string `json:"access_token"`
				Config      struct {
					PostgresChanges []hub.Binding `json:"postgres_changes"`
				} `json:"config"`
			} `json:"payload"`
		}
		if json.Unmarshal(data, &frame) != nil {
			return
		}
		switch frame.Event {
		case "access_token":
			f.with(func() { f.calls = append(f.calls, "REALTIME access_token "+frame.Payload.AccessToken) })
		case "heartbeat":
			f.send(conn, `{"ref":"`+frame.Ref+`","event":"phx_reply","payload":{"status":"ok","response":{}},"topic":"phoenix"}`)
		case "phx_join":
			f.mu.Lock()
			_, known := f.tokens[frame.Payload.AccessToken]
			subscribe := f.subscribe
			f.mu.Unlock()
			if !known || len(frame.Payload.Config.PostgresChanges) != 1 {
				f.send(conn, `{"ref":"1","event":"phx_reply","payload":{"status":"error","response":{"reason":"bad join"}},"topic":"`+frame.Topic+`"}`)
				continue
			}
			f.send(conn, `{"ref":"1","event":"phx_reply","payload":{"status":"ok","response":{}},"topic":"`+frame.Topic+`"}`)
			f.with(func() {
				f.sockets = append(f.sockets, conn)
				f.topic = frame.Topic
			})
			binding := frame.Payload.Config.PostgresChanges[0]
			joined := "JOIN " + binding.Event + " " + binding.Schema + "." + binding.Table + " " + binding.Filter
			f.with(func() { f.calls = append(f.calls, joined) })
			f.joined <- joined
			if subscribe {
				f.send(conn, `{"ref":null,"event":"system","payload":{"message":"Subscribed to PostgreSQL","status":"ok","extension":"postgres_changes","channel":"x"},"topic":"`+frame.Topic+`"}`)
			}
		}
	}
}

func (f *fakeHub) send(conn *websocket.Conn, frame string) {
	_ = conn.Write(context.Background(), websocket.MessageText, []byte(frame))
}

// change sends the UPDATE of order id on the newest socket, with the timestamps as ISO strings, as Realtime does.
func (f *fakeHub) change(id string) {
	var conn *websocket.Conn
	var frame string
	f.with(func() {
		conn = f.sockets[len(f.sockets)-1]
		record := fmt.Sprintf(`{"order_id":%q,"status":%q,"exp":"2026-12-03T10:05:00+00:00","asked_by":%q}`, id, f.orders[id].status, testUserID)
		frame = `{"ref":null,"event":"postgres_changes","payload":{"data":{"type":"UPDATE","table":"hub_orders","schema":"public","record":` +
			record + `,"commit_timestamp":"2026-12-03T10:00:01Z"},"ids":[1]},"topic":"` + f.topic + `"}`
	})
	f.send(conn, frame)
}

func (f *fakeHub) closeSockets() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, conn := range f.sockets {
		_ = conn.CloseNow()
	}
}

// waitJoined waits for the CLI's join and returns its binding.
func (f *fakeHub) waitJoined() string {
	select {
	case binding := <-f.joined:
		return binding
	case <-time.After(5 * time.Second):
		f.t.Error("no join within 5 s")
		return ""
	}
}

func runMain(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Main(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// shortBackoff makes a reconnect of the CLI's socket wait milliseconds.
func shortBackoff(t *testing.T) {
	before := hub.Backoffs
	hub.Backoffs = []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 100 * time.Millisecond}
	t.Cleanup(func() { hub.Backoffs = before })
}

// shortDelays makes an order's wait take milliseconds.
func shortDelays(t *testing.T) {
	before := []time.Duration{ringAfter, ringEvery, answerGrace}
	ringAfter, ringEvery, answerGrace = 50*time.Millisecond, 100*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { ringAfter, ringEvery, answerGrace = before[0], before[1], before[2] })
}
