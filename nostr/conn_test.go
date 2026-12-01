package nostr_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/nostr"
)

// A relay that goes silent without a close (the route died) ends the connection within PingEvery + PingTimeout, the
// production values, and Err says no pong came.
func TestASilentRelayEndsTheConnection(t *testing.T) {
	relay := fakes.NewRelay()
	defer relay.Stop()
	pipe := fakes.NewPipe(strings.TrimPrefix(relay.URL(), "ws://"))
	defer pipe.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := nostr.Dial(ctx, "ws://"+pipe.Addr(), nostr.Handlers{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Subscribe(ctx, "orders", map[string]any{"kinds": []int{25801}, "limit": 0}); err != nil {
		t.Fatal(err)
	}
	frozen := time.Now()
	pipe.Freeze()
	select {
	case <-conn.Done():
	case <-time.After(nostr.PingEvery + nostr.PingTimeout + 5*time.Second):
		t.Fatal("the connection to a silent relay did not end")
	}
	if took := time.Since(frozen); took > nostr.PingEvery+nostr.PingTimeout+time.Second {
		t.Fatalf("ended after %v", took)
	}
	if err := conn.Err(); err == nil || !strings.Contains(err.Error(), "no pong within 10s") {
		t.Fatalf("%v", err)
	}
}

// A relay that answers keeps the connection past several pings.
func TestARelayThatAnswersPingsStaysConnected(t *testing.T) {
	relay := fakes.NewRelay()
	defer relay.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := nostr.Dial(ctx, relay.URL(), nostr.Handlers{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-conn.Done():
		t.Fatalf("ended: %v", conn.Err())
	case <-time.After(2*nostr.PingEvery + nostr.PingTimeout):
	}
}

// TestDialFollowsNoRedirect (review finding 5): a relay that answers the upgrade with a redirect cannot send the node,
// a root process inside the device's network, to another host or port.
func TestDialFollowsNoRedirect(t *testing.T) {
	var reached atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { reached.Add(1) }))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, target.URL+"/", http.StatusFound)
	}))
	defer redirector.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := nostr.Dial(ctx, "ws://"+strings.TrimPrefix(redirector.URL, "http://"), nostr.Handlers{}, nil)
	if err == nil || !strings.Contains(err.Error(), "answered 302") || reached.Load() != 0 {
		t.Fatalf("dial: %v; the redirect target was called %d times", err, reached.Load())
	}
}
