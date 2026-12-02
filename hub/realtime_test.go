package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

var deviceBinding = Binding{Event: "*", Schema: "public", Table: "hub_orders", Filter: "device=eq.u-1"}

// fakeRealtime is a Phoenix server for one socket. It answers heartbeats while replyBeats is set and hands every
// other frame the client sends to got.
type fakeRealtime struct {
	url        string
	replyBeats atomic.Bool
	query      chan url.Values
	conns      chan *websocket.Conn
	got        chan frame
	beats      chan frame
	ended      chan error // the server's read failed: the client closed the socket
}

func newFakeRealtime(t *testing.T, replyBeats bool) *fakeRealtime {
	f := &fakeRealtime{query: make(chan url.Values, 1), conns: make(chan *websocket.Conn, 1), got: make(chan frame, 100),
		beats: make(chan frame, 1000), ended: make(chan error, 1)}
	f.replyBeats.Store(replyBeats)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realtime/v1/websocket" {
			http.NotFound(w, r)
			return
		}
		f.query <- r.URL.Query()
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		f.conns <- conn
		for {
			_, data, err := conn.Read(context.Background())
			if err != nil {
				f.ended <- err
				return
			}
			var got frame
			if err := json.Unmarshal(data, &got); err != nil {
				t.Errorf("the client sent a frame that is not JSON: %s", data)
				continue
			}
			if got.Event != "heartbeat" {
				f.got <- got
				continue
			}
			f.beats <- got
			if f.replyBeats.Load() {
				reply := `{"ref":"` + got.Ref + `","event":"phx_reply","payload":{"status":"ok","response":{}},"topic":"phoenix"}`
				_ = conn.Write(context.Background(), websocket.MessageText, []byte(reply))
			}
		}
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// listen joins with heartbeat as the period and returns the channel, the server's side of the socket and the join.
func (f *fakeRealtime) listen(t *testing.T, heartbeat time.Duration) (*Channel, *websocket.Conn, frame) {
	t.Helper()
	c := New(Link{URL: f.url, Key: testKey})
	c.heartbeat = heartbeat
	ch, err := c.Listen(context.Background(), "token-1", deviceBinding)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ch.Close)
	conn := receive(t, f.conns)
	return ch, conn, receive(t, f.got)
}

func receive[T any](t *testing.T, from <-chan T) T {
	t.Helper()
	select {
	case v := <-from:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("nothing came within 5 s")
		panic("unreachable")
	}
}

func serverSends(t *testing.T, conn *websocket.Conn, text string) {
	t.Helper()
	if err := conn.Write(context.Background(), websocket.MessageText, []byte(text)); err != nil {
		t.Fatal(err)
	}
}

func next(t *testing.T, ch *Channel) Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	event, err := ch.Next(ctx)
	if err != nil {
		t.Fatalf("no event within 5 s: %v", err)
	}
	return event
}

func expectClosed(t *testing.T, ch *Channel, f *fakeRealtime, reason string) {
	t.Helper()
	event := next(t, ch)
	if event.Kind != Closed || event.Err == nil || !strings.Contains(event.Err.Error(), reason) {
		t.Fatalf("event %+v; want Closed with %q", event, reason)
	}
	if again := next(t, ch); again.Kind != Closed {
		t.Fatalf("after Closed came %+v", again)
	}
	receive(t, f.ended)
}

// joinReply and the frames below have the shape Realtime sends.
func joinReply(topic string) string {
	return `{"ref":"1","event":"phx_reply","payload":{"status":"ok","response":{"postgres_changes":[{"id":1,"event":"*","filter":"device=eq.u-1","schema":"public","table":"hub_orders"}]}},"topic":"` + topic + `"}`
}

func subscribed(topic string) string {
	return `{"ref":null,"event":"system","payload":{"message":"Subscribed to PostgreSQL","status":"ok","extension":"postgres_changes","channel":"` +
		strings.TrimPrefix(topic, "realtime:") + `"},"topic":"` + topic + `"}`
}

const orderRecord = `{"order_id": "0123456789abcdef0123456789abcdef", "device": "u-1", "status": "new", "signed": "p.s"}`

func change(topic string) string {
	return `{"ref":null,"event":"postgres_changes","payload":{"data":{"table":"hub_orders","type":"INSERT","record":` + orderRecord +
		`,"columns":[{"name": "order_id", "type": "text"}],"errors":null,"schema":"public","commit_timestamp":"2026-12-02T18:46:56.065Z"},"ids":[1]},"topic":"` + topic + `"}`
}

func TestListenJoinsAndReportsJoinSubscribedAndChanges(t *testing.T) {
	f := newFakeRealtime(t, true)
	ch, conn, join := f.listen(t, heartbeatEvery)
	if query := receive(t, f.query); query.Get("apikey") != testKey || query.Get("vsn") != "1.0.0" {
		t.Errorf("query %v", query)
	}
	var payload struct {
		AccessToken string `json:"access_token"`
		Config      struct {
			PostgresChanges []Binding `json:"postgres_changes"`
			Private         bool      `json:"private"`
		} `json:"config"`
	}
	if err := json.Unmarshal(join.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if join.Event != "phx_join" || join.Ref != "1" || join.JoinRef != "1" || !strings.HasPrefix(join.Topic, "realtime:") ||
		payload.AccessToken != "token-1" || len(payload.Config.PostgresChanges) != 1 || payload.Config.PostgresChanges[0] != deviceBinding {
		t.Fatalf("join %+v, payload %s", join, join.Payload)
	}

	serverSends(t, conn, joinReply(join.Topic))
	if event := next(t, ch); event.Kind != Joined {
		t.Fatalf("%+v; want Joined", event)
	}
	serverSends(t, conn, `{"ref":null,"event":"system","payload":{"message":"something else","status":"ok","extension":"presence"},"topic":"`+join.Topic+`"}`)
	serverSends(t, conn, subscribed(join.Topic))
	if event := next(t, ch); event.Kind != Subscribed {
		t.Fatalf("%+v; want Subscribed", event)
	}
	serverSends(t, conn, change("realtime:another"))
	serverSends(t, conn, `{"ref":null,"event":"broadcast","payload":{"event":"postgres_changes","payload":{}},"topic":"`+join.Topic+`"}`)
	serverSends(t, conn, change(join.Topic))
	event := next(t, ch)
	if event.Kind != Changed || event.Type != "INSERT" || string(event.Record) != orderRecord {
		t.Fatalf("%+v (record %s); want the INSERT of the order", event, event.Record)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if extra, err := ch.Next(ctx); err == nil {
		t.Fatalf("an event %+v from a frame of another topic or a broadcast", extra)
	}
}

func TestHeartbeatsWithRepliesKeepTheChannelOpen(t *testing.T) {
	f := newFakeRealtime(t, true)
	ch, _, _ := f.listen(t, 20*time.Millisecond)
	for i := 1; i <= 5; i++ {
		beat := receive(t, f.beats)
		if beat.Topic != "phoenix" || string(beat.Payload) != "{}" || beat.JoinRef != "" || beat.Ref != strconv.Itoa(i+1) {
			t.Fatalf("heartbeat %d: %+v", i, beat)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if event, err := ch.Next(ctx); err == nil {
		t.Fatalf("%+v while every heartbeat got its reply", event)
	}
}

func TestAHeartbeatWithoutAReplyClosesTheChannel(t *testing.T) {
	f := newFakeRealtime(t, false)
	ch, conn, join := f.listen(t, 20*time.Millisecond)
	serverSends(t, conn, joinReply(join.Topic))
	if event := next(t, ch); event.Kind != Joined {
		t.Fatalf("%+v; want Joined", event)
	}
	expectClosed(t, ch, f, "no heartbeat reply within 20ms")
}

func TestSetTokenSendsTheAccessTokenOnTheChannel(t *testing.T) {
	f := newFakeRealtime(t, true)
	ch, _, join := f.listen(t, heartbeatEvery)
	if err := ch.SetToken("token-2"); err != nil {
		t.Fatal(err)
	}
	sent := receive(t, f.got)
	if sent.Topic != join.Topic || sent.Event != "access_token" || sent.JoinRef != "1" || sent.Ref == "" || sent.Ref == "1" ||
		string(sent.Payload) != `{"access_token":"token-2"}` {
		t.Fatalf("%+v %s", sent, sent.Payload)
	}
}

func TestTheChannelClosesWithItsReason(t *testing.T) {
	for name, c := range map[string]struct {
		frame  func(topic string) string
		reason string
	}{
		"a system error": {func(topic string) string {
			return `{"ref":null,"event":"system","payload":{"message":":signature_error","status":"error","extension":"system","channel":"x"},"topic":"` + topic + `"}`
		}, ":signature_error"},
		"phx_close": {func(topic string) string {
			return `{"ref":"1","event":"phx_close","payload":{},"topic":"` + topic + `"}`
		}, "closed the channel"},
		"phx_error": {func(topic string) string {
			return `{"ref":"1","event":"phx_error","payload":{},"topic":"` + topic + `"}`
		}, "failed"},
		"a refused join": {func(topic string) string {
			return `{"ref":"1","event":"phx_reply","payload":{"status":"error","response":{"reason":"JwtSignatureError: Failed to validate JWT signature"}},"topic":"` + topic + `"}`
		}, "JwtSignatureError"},
		"a frame that is not JSON": {func(string) string { return `{"topic"` }, "not JSON"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeRealtime(t, true)
			ch, conn, join := f.listen(t, heartbeatEvery)
			serverSends(t, conn, c.frame(join.Topic))
			expectClosed(t, ch, f, c.reason)
		})
	}
}

func TestAReadErrorClosesTheChannel(t *testing.T) {
	f := newFakeRealtime(t, true)
	ch, conn, _ := f.listen(t, heartbeatEvery)
	_ = conn.CloseNow()
	event := next(t, ch)
	if event.Kind != Closed || event.Err == nil || !strings.Contains(event.Err.Error(), "realtime read") {
		t.Fatalf("%+v; want Closed by the read", event)
	}
}

func TestCloseEndsTheChannel(t *testing.T) {
	f := newFakeRealtime(t, true)
	ch, _, _ := f.listen(t, heartbeatEvery)
	ch.Close()
	expectClosed(t, ch, f, "closed by this program")
	if err := ch.SetToken("token-2"); err == nil {
		t.Fatal("SetToken on a closed channel said nothing")
	}
}
