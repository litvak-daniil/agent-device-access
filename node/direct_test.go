package node

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/wire"
)

func TestTheDirectPortRunsNoOrderBeforeTheClockSettles(t *testing.T) {
	r := newRig(t)
	stale := time.Unix(testNow, 0).Add(-time.Hour)
	clk := &clock.Clock{Local: func() time.Time { return stale }, Monotonic: func() time.Duration { return 0 }}
	r.node.clock = clk
	server := httptest.NewServer(directHandler(r.node, newLink(r.node)))
	defer server.Close()
	message := orderMessage(r.token(nil), r.order("early", nil))
	post := func() (int, wire.Answer) {
		body, _ := json.Marshal(message)
		resp, err := http.Post(server.URL+"/orders", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var reply struct {
			Answer string `json:"answer"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&reply)
		var answer wire.Answer
		_ = wire.Open(r.node.pub, reply.Answer, &answer)
		return resp.StatusCode, answer
	}
	if status, answer := post(); status != http.StatusServiceUnavailable || r.runsNow() != 0 || len(r.node.journalCopy()) != 0 {
		t.Fatalf("before the clock settled: %d %+v, runs %d, journal %d", status, answer, r.runsNow(), len(r.node.journalCopy()))
	}
	for _, source := range []string{"g1", "g2"} {
		clk.Observe(source, time.Unix(testNow, 0).UTC().Format(http.TimeFormat))
	}
	if status, answer := post(); status != http.StatusOK || answer.Decision != "accepted" || r.runsNow() != 1 {
		t.Fatalf("once the sources agree: %d %+v, runs %d", status, answer, r.runsNow())
	}
}

func serveDirectForTest(t *testing.T, server *http.Server) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return listener.Addr().String()
}

func TestTheDirectPortClosesAConnectionThatSendsNoWholeRequest(t *testing.T) {
	r := newRig(t)
	addr := serveDirectForTest(t, directServer(directHandler(r.node, newLink(r.node))))
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("POST /orders HTTP/1.1\r\nHost: device\r\n")); err != nil { // the header never ends
		t.Fatal(err)
	}
	started := time.Now()
	_ = conn.SetReadDeadline(started.Add(directHeaderTimeout + 5*time.Second))
	_, err = conn.Read(make([]byte, 1))
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatalf("the node still held the connection after %v", time.Since(started).Round(time.Second))
	}
	t.Logf("closed after %v: %v", time.Since(started).Round(time.Millisecond), err)
}

func TestAnOrderLongerThanTheDirectPortTimeoutsIsAnswered(t *testing.T) {
	r := newRig(t)
	server := directServer(directHandler(r.node, newLink(r.node)))
	if server.WriteTimeout != 0 && server.WriteTimeout <= maxSleepS*time.Second {
		t.Fatalf("WriteTimeout %v would cut the answer of a sleep of %d s", server.WriteTimeout, maxSleepS)
	}
	server.ReadTimeout, server.IdleTimeout = 200*time.Millisecond, 200*time.Millisecond // shorter than the order
	addr := serveDirectForTest(t, server)
	body, _ := json.Marshal(orderMessage(r.token(nil), r.order("long", map[string]any{"kind": "sleep", "args": json.RawMessage(`{"seconds":1}`)})))
	resp, err := http.Post("http://"+addr+"/orders", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var reply struct {
		Answer string `json:"answer"`
	}
	var answer wire.Answer
	if json.NewDecoder(resp.Body).Decode(&reply) != nil || wire.Open(r.node.pub, reply.Answer, &answer) != nil || answer.Output != "slept 1s" {
		t.Fatalf("status %d, answer %+v", resp.StatusCode, answer)
	}
}
