package nostr_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/coder/websocket"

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

// A relay that answers one event with OK three times, as a broken or hostile relay may, does not stop the
// connection. Publish takes the first OK and the channel it waits on holds the second; a third OK that the read loop
// routes to that channel before Publish's deferred delete has nowhere to go. A blocking send there stopped the read
// loop for good: the connection read nothing more and never ended, so the node never reconnected.
func TestRepeatedOKsDoNotStopTheConnection(t *testing.T) {
	// With one P, the Publish goroutine that the first OK wakes runs only once the read loop blocks, so the read loop
	// routes all three OKs before Publish deletes its waiter: the order in which a blocking send wedges the loop.
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)
	relay := fakes.NewRelay()
	defer relay.Stop()
	relay.Set(func(r *fakes.Relay) { r.Mode = fakes.RepeatOK })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := nostr.Dial(ctx, relay.URL(), nostr.Handlers{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	key, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 { // each publish after the first gets its OK only if the read loop still reads
		e := nostr.Event{CreatedAt: int64(i), Kind: 1}
		if err := e.Sign(key); err != nil {
			t.Fatal(err)
		}
		publishCtx, cancelPublish := context.WithTimeout(context.Background(), 5*time.Second)
		ok, err := conn.Publish(publishCtx, e)
		cancelPublish()
		if err != nil || !ok.Accepted {
			t.Fatalf("publish %d: %v %+v; the connection stopped reading after the repeated OKs", i, err, ok)
		}
	}
	relay.Stop()
	select {
	case <-conn.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the connection did not notice that the relay closed it")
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

// TestAMessageWithAFieldOfTheWrongTypeIsSkipped: a relay is trusted for nothing, so a message whose subscription id,
// notice or reason is not a string reaches no handler (it used to arrive with an empty string in its place); the
// well-formed message after it does.
func TestAMessageWithAFieldOfTheWrongTypeIsSkipped(t *testing.T) {
	key, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	event := nostr.Event{CreatedAt: 1, Kind: 1}
	if err := event.Sign(key); err != nil {
		t.Fatal(err)
	}
	eventJSON, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for _, message := range []string{
			`["EVENT",5,` + string(eventJSON) + `]`, `["NOTICE",5]`, `["CLOSED","orders",7]`,
			`["EVENT","orders",` + string(eventJSON) + `]`, `["NOTICE","fine"]`,
		} {
			if err := ws.Write(r.Context(), websocket.MessageText, []byte(message)); err != nil {
				return
			}
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	var mu sync.Mutex
	var seen []string
	note := func(what string) { mu.Lock(); seen = append(seen, what); mu.Unlock() }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := nostr.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nostr.Handlers{
		Event:  func(sub string, _ nostr.Event) { note("event " + sub) },
		Notice: func(text string) { note("notice " + text) },
		Closed: func(_ *nostr.Conn, sub, reason string) { note("closed " + sub + " " + reason) },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		mu.Lock()
		done := len(seen) >= 2
		mu.Unlock()
		if done {
			break
		}
	}
	time.Sleep(100 * time.Millisecond) // anything wrongly dispatched after the two
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"event orders", "notice fine"}; !slices.Equal(seen, want) {
		t.Fatalf("the handlers saw %q, want %q", seen, want)
	}
}
