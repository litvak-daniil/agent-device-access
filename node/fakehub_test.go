package node

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	testHubKey = "sb_publishable_test"
	testUserID = "u-box"
)

// fakeHub is the hub's Auth, node_take, node_answer, /join and a Phoenix socket for one device. Every token the node
// uses must already be in <dir>/login.json.
type fakeHub struct {
	t     *testing.T
	url   string
	close func() // closes the server, waiting for the handlers that run, socket handlers too
	dir   string // the node's state directory, set by checkTokensAgainst

	// sockets counts the socket handlers: the server stops waiting for a connection once the handler hijacks it.
	sockets sync.WaitGroup

	mu        sync.Mutex
	queue     []takenOrder // node_take hands out the first, as the hub hands out the oldest new order
	replays   []takenOrder // once queue is empty, node_take hands out the first on every take until node_answer answers it
	hubAhead  time.Duration
	expired   int // node_take answers this many takes 401, as for a session that ended
	password  func() (int, string)
	refresh   func() (int, string)
	joinReply func(body string) (int, string)
	conn      *websocket.Conn // the socket the node joined last
	topic     string

	grants  chan string // "password" or "refresh_token", per grant asked
	joins   chan string // the access token of each phx_join
	tokens  chan string // the access token of each access_token frame
	answers chan nodeAnswer
	takes   chan string // the p_version of each node_take
}

type nodeAnswer struct {
	OrderID string `json:"p_order_id"`
	Signed  string `json:"p_signed"`
}

func sessionReply(access, refresh string, expiresAt time.Time) string {
	return fmt.Sprintf(`{"access_token":%q,"token_type":"bearer","expires_in":3600,"expires_at":%d,"refresh_token":%q,`+
		`"user":{"id":%q,"email":"device-box-0123abcd@devices.invalid","aud":"authenticated"}}`, access, expiresAt.Unix(), refresh, testUserID)
}

func newFakeHub(t *testing.T) *fakeHub {
	h := &fakeHub{t: t, grants: make(chan string, 100), joins: make(chan string, 100), tokens: make(chan string, 100),
		answers: make(chan nodeAnswer, 100), takes: make(chan string, 1000)}
	// Auth's expires_at is on the hub's clock.
	h.password = func() (int, string) { return 200, sessionReply("at-1", "rt-1", time.Now().Add(h.hubAhead+time.Hour)) }
	h.refresh = func() (int, string) { return 200, sessionReply("at-2", "rt-2", time.Now().Add(h.hubAhead+time.Hour)) }
	h.joinReply = func(string) (int, string) {
		return 200, `{"name":"box","email":"device-box-0123abcd@devices.invalid","password":"pw-box"}`
	}
	srv := httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(srv.Close)
	h.url = srv.URL
	h.close = func() {
		srv.Close()
		h.sockets.Wait()
	}
	return h
}

func (h *fakeHub) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/realtime/v1/websocket" {
		h.serveSocket(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if r.Header.Get("apikey") != testHubKey {
		h.t.Errorf("%s %s without the publishable key", r.Method, r.URL.Path)
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	status, reply := 404, `{"message":"no such route"}`
	switch r.URL.Path + "?" + r.URL.RawQuery {
	case "/auth/v1/token?grant_type=password":
		h.grants <- "password"
		status, reply = h.lock(h.password)
	case "/auth/v1/token?grant_type=refresh_token":
		h.grants <- "refresh_token"
		status, reply = h.lock(h.refresh)
	case "/rest/v1/rpc/node_take?":
		h.mustBeStored(token, "node_take")
		var args struct {
			Version string `json:"p_version"`
		}
		_ = json.Unmarshal(body, &args)
		h.takes <- args.Version
		h.mu.Lock()
		if h.expired > 0 {
			h.expired--
			h.mu.Unlock()
			status, reply = 401, `{"code":"PGRST303","message":"JWT expired"}`
			break
		}
		orders := []byte("[]")
		if len(h.queue) > 0 {
			orders, _ = json.Marshal(h.queue[:1])
			h.queue = h.queue[1:]
		} else if len(h.replays) > 0 {
			orders, _ = json.Marshal(h.replays[:1])
		}
		now := unixSeconds(time.Now().Add(h.hubAhead))
		h.mu.Unlock()
		status, reply = 200, fmt.Sprintf(`{"now": %.6f, "orders": %s}`, now, orders)
	case "/rest/v1/rpc/node_answer?":
		h.mustBeStored(token, "node_answer")
		var answer nodeAnswer
		_ = json.Unmarshal(body, &answer)
		if len(answer.Signed) > wire.MaxAnswerBytes {
			status, reply = 400, `{"code":"P0001","message":"the answer is empty or over 256 KiB"}`
			break
		}
		h.mu.Lock()
		h.replays = slices.DeleteFunc(h.replays, func(row takenOrder) bool { return row.OrderID == answer.OrderID })
		h.mu.Unlock()
		h.answers <- answer
		status, reply = 200, ""
	case "/functions/v1/hub/join?":
		status, reply = h.joinReply(string(body))
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, reply)
}

func (h *fakeHub) lock(reply func() (int, string)) (int, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return reply()
}

// checkTokensAgainst makes the hub hold every token the node uses against <dir>/login.json. Call it after the
// t.TempDir that holds dir: cleanups run last registered first, so the hub, waiting for the handlers that read dir,
// closes before dir is removed.
func (h *fakeHub) checkTokensAgainst(dir string) {
	h.dir = dir
	h.t.Cleanup(h.close)
}

// mustBeStored fails the test when the node uses a session it has not written to login.json yet.
func (h *fakeHub) mustBeStored(token, use string) {
	raw, err := atomicfile.ReadFile(filepath.Join(h.dir, loginFile)) // the node may be replacing it
	var stored login
	if err != nil || json.Unmarshal(raw, &stored) != nil || stored.AccessToken != token {
		h.t.Errorf("%s with the token %q, while login.json holds %s (%v)", use, token, raw, err)
	}
}

type phoenixFrame struct {
	Topic   string          `json:"topic"`
	Event   string          `json:"event"`
	Payload json.RawMessage `json:"payload"`
	Ref     *string         `json:"ref"`
	JoinRef *string         `json:"join_ref,omitempty"`
}

func (h *fakeHub) serveSocket(w http.ResponseWriter, r *http.Request) {
	h.sockets.Add(1) // before the hijack in Accept, so srv.Close returns after it
	defer h.sockets.Done()
	if r.URL.Query().Get("apikey") != testHubKey {
		h.t.Errorf("the socket without the publishable key: %s", r.URL.RawQuery)
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	for {
		_, data, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		var f phoenixFrame
		if err := json.Unmarshal(data, &f); err != nil {
			h.t.Errorf("a frame that is not JSON: %s", data)
			return
		}
		var payload struct {
			AccessToken string `json:"access_token"`
			Config      struct {
				PostgresChanges []map[string]string `json:"postgres_changes"`
			} `json:"config"`
		}
		_ = json.Unmarshal(f.Payload, &payload)
		switch f.Event {
		case "heartbeat":
			h.send(conn, phoenixFrame{Topic: "phoenix", Event: "phx_reply", Ref: f.Ref, Payload: json.RawMessage(`{"status":"ok","response":{}}`)})
		case "phx_join":
			h.mustBeStored(payload.AccessToken, "the Realtime join")
			binding := payload.Config.PostgresChanges
			want := map[string]string{"event": "*", "schema": "public", "table": "hub_orders", "filter": "device=eq." + testUserID}
			if len(binding) != 1 || fmt.Sprint(binding[0]) != fmt.Sprint(want) {
				h.t.Errorf("the binding %v, want %v", binding, want)
			}
			h.mu.Lock()
			h.conn, h.topic = conn, f.Topic
			h.mu.Unlock()
			h.send(conn, phoenixFrame{Topic: f.Topic, Event: "phx_reply", Ref: f.Ref, JoinRef: f.JoinRef,
				Payload: json.RawMessage(`{"status":"ok","response":{"postgres_changes":[{"id":1}]}}`)})
			h.joins <- payload.AccessToken
			h.send(conn, phoenixFrame{Topic: f.Topic, Event: "system",
				Payload: json.RawMessage(`{"message":"Subscribed to PostgreSQL","status":"ok","extension":"postgres_changes","channel":"x"}`)})
		case "access_token":
			h.mustBeStored(payload.AccessToken, "the channel's access_token")
			h.tokens <- payload.AccessToken
		}
	}
}

func (h *fakeHub) send(conn *websocket.Conn, f phoenixFrame) {
	raw, _ := json.Marshal(f)
	_ = conn.Write(context.Background(), websocket.MessageText, raw)
}

func (h *fakeHub) add(rows ...takenOrder) {
	h.mu.Lock()
	h.queue = append(h.queue, rows...)
	h.mu.Unlock()
}

// replay hands out rows again, as a hub that replays an order. A take still running on the hub when the node that
// sent it stopped cannot take them away from the next node.
func (h *fakeHub) replay(rows ...takenOrder) {
	h.mu.Lock()
	h.replays = append(h.replays, rows...)
	h.mu.Unlock()
}

// doorbell sends a change of an order row with this status, as Realtime does: the times are ISO strings.
func (h *fakeHub) doorbell(orderID, status string) {
	h.mu.Lock()
	conn, topic := h.conn, h.topic
	h.mu.Unlock()
	record := fmt.Sprintf(`{"order_id":%q,"device":%q,"status":%q,"exp":"2026-12-03T10:05:00+00:00","rung_at":null}`, orderID, testUserID, status)
	h.send(conn, phoenixFrame{Topic: topic, Event: "postgres_changes",
		Payload: json.RawMessage(`{"data":{"table":"hub_orders","type":"UPDATE","record":` + record + `}}`)})
}

func (h *fakeHub) dropSocket() {
	h.mu.Lock()
	conn := h.conn
	h.mu.Unlock()
	_ = conn.CloseNow()
}

func receive[T any](t *testing.T, from <-chan T, within time.Duration) T {
	t.Helper()
	select {
	case v := <-from:
		return v
	case <-time.After(within):
		t.Fatalf("nothing came within %v", within)
		panic("unreachable")
	}
}

func nothingFor[T any](t *testing.T, from <-chan T, d time.Duration) {
	t.Helper()
	select {
	case v := <-from:
		t.Fatalf("%+v came, and nothing should have", v)
	case <-time.After(d):
	}
}
