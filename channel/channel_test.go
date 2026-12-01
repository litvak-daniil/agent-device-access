package channel

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/nostr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// TestASubscriptionTheRelayClosedIsOpenedAgain (CONTRACT.md, "Channel" 8): every ResubmitEvery without an answer the
// sender subscribes again on every relay that holds no live subscription. A relay that ended the sender's subscription
// with CLOSED after the order went out holds none, so the answer to the next copy must reach the sender.
func TestASubscriptionTheRelayClosedIsOpenedAgain(t *testing.T) {
	relay := fakes.NewRelay()
	defer relay.Stop()
	device := keys.Transport{Nostr: mustNostrKey(t), X25519: mustX25519(t)}
	sender := keys.Transport{Nostr: mustNostrKey(t), X25519: mustX25519(t)}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	orders := make(chan nostr.Event, 16)
	deviceConn, err := nostr.Dial(ctx, relay.URL(), nostr.Handlers{Event: func(_ string, e nostr.Event) { orders <- e }}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer deviceConn.Close()
	if err := deviceConn.Subscribe(ctx, "orders", nostr.Filter(nostr.OrderKind, nostr.PubKeyHex(device.Nostr))); err != nil {
		t.Fatal(err)
	}
	go func() { // the device: answers every copy; before the first answer the relay closes the sender's subscription
		for copies := 0; ; copies++ {
			var order nostr.Event
			select {
			case order = <-orders:
			case <-ctx.Done():
				return
			}
			if copies == 0 {
				time.Sleep(500 * time.Millisecond) // the sender has had the relay's OK for the first copy
				relay.CloseSubscriptions(subscription, "error: shutting down idle subscriptions")
			}
			events, err := nostr.AnswerEvents(device.Nostr, time.Now().Unix(), order.PubKey, order.ID, sender.X25519.PublicKey(), []byte("the answer"))
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = deviceConn.Publish(ctx, events[0])
		}
	}()
	c, err := Open(sender, records.Device{Nostr: nostr.PubKeyHex(device.Nostr), X25519: device.X25519.PublicKey(), Relays: []string{relay.URL()}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if blob, err := c.Deliver(wire.OrderMessage{Token: "t", Order: "o"}, ResubmitEvery+5*time.Second); blob != "the answer" {
		t.Fatalf("%q, %v", blob, err)
	}
}

// TestCloseEndsAConnectionWhoseEventsNobodyReads: only Deliver reads the events the relays send. A relay that keeps
// sending when no Deliver runs fills the buffer; Close must still end that connection, not leave its read loop
// waiting on the buffer until the process exits.
func TestCloseEndsAConnectionWhoseEventsNobodyReads(t *testing.T) {
	relay := fakes.NewRelay()
	defer relay.Stop()
	device := keys.Transport{Nostr: mustNostrKey(t), X25519: mustX25519(t)}
	sender := keys.Transport{Nostr: mustNostrKey(t), X25519: mustX25519(t)}
	c, err := Open(sender, records.Device{Nostr: nostr.PubKeyHex(device.Nostr), X25519: device.X25519.PublicKey(), Relays: []string{relay.URL()}})
	if err != nil {
		t.Fatal(err)
	}
	conn := c.conns[relay.URL()]
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	publisher, err := nostr.Dial(ctx, relay.URL(), nostr.Handlers{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()
	answer := nostr.Event{CreatedAt: 1, Kind: nostr.AnswerKind, Tags: [][]string{{"p", nostr.PubKeyHex(sender.Nostr)}}, Content: "x"}
	if err := answer.Sign(device.Nostr); err != nil {
		t.Fatal(err)
	}
	for range cap(c.events) + 2 {
		if _, err := publisher.Publish(ctx, answer); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(10 * time.Second); len(c.events) < cap(c.events); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d events in the buffer", len(c.events), cap(c.events))
		}
	}
	c.Close()
	select {
	case <-conn.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("after Close the connection's read loop still waits on the event buffer")
	}
}

func mustNostrKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	key, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mustX25519(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestNoAnswerNamesTheLastFailedResubmit: the first copy is taken, the relay then refuses every later one, and nobody
// answers; the error says that the resubmits failed and why, not only that no answer came.
func TestNoAnswerNamesTheLastFailedResubmit(t *testing.T) {
	relay := fakes.NewRelay()
	defer relay.Stop()
	device := keys.Transport{Nostr: mustNostrKey(t), X25519: mustX25519(t)}
	sender := keys.Transport{Nostr: mustNostrKey(t), X25519: mustX25519(t)}
	c, err := Open(sender, records.Device{Nostr: nostr.PubKeyHex(device.Nostr), X25519: device.X25519.PublicKey(), Relays: []string{relay.URL()}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.AfterFunc(time.Second, func() { relay.Set(func(r *fakes.Relay) { r.Mode = fakes.RateLimited }) })
	_, err = c.Deliver(wire.OrderMessage{Token: "t", Order: "o"}, ResubmitEvery+2*time.Second)
	if !errors.Is(err, ErrNoAnswer) || !strings.Contains(err.Error(), "the last resubmit failed") || !strings.Contains(err.Error(), "rate-limited") {
		t.Fatalf("%v", err)
	}
}

// hangingRelay accepts TCP connections and never answers the websocket upgrade.
func hangingRelay(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range held {
			conn.Close()
		}
	})
	return "ws://" + listener.Addr().String()
}

// TestAHangingRelayDoesNotHoldUpTheWait: two relays of the device lost their connection and hang (TCP taken, no
// upgrade). Their redial at the first resubmit takes relayTimeout each; the wait goes on beside it, so an answer that
// arrives meanwhile is returned when it arrives, not reported as "no answer" after the dials.
func TestAHangingRelayDoesNotHoldUpTheWait(t *testing.T) {
	relay := fakes.NewRelay()
	defer relay.Stop()
	device := keys.Transport{Nostr: mustNostrKey(t), X25519: mustX25519(t)}
	sender := keys.Transport{Nostr: mustNostrKey(t), X25519: mustX25519(t)}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	orders := make(chan nostr.Event, 16)
	deviceConn, err := nostr.Dial(ctx, relay.URL(), nostr.Handlers{Event: func(_ string, e nostr.Event) { orders <- e }}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer deviceConn.Close()
	if err := deviceConn.Subscribe(ctx, "orders", nostr.Filter(nostr.OrderKind, nostr.PubKeyHex(device.Nostr))); err != nil {
		t.Fatal(err)
	}
	c, err := Open(sender, records.Device{Nostr: nostr.PubKeyHex(device.Nostr), X25519: device.X25519.PublicKey(), Relays: []string{relay.URL()}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.device.Relays = append(c.device.Relays, hangingRelay(t), hangingRelay(t)) // lost after Open
	start := time.Now()
	go func() { // the device answers late: after the resubmit has started the redials
		order := <-orders
		time.Sleep(ResubmitEvery + 2*time.Second)
		events, err := nostr.AnswerEvents(device.Nostr, time.Now().Unix(), order.PubKey, order.ID, sender.X25519.PublicKey(), []byte("the answer"))
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = deviceConn.Publish(ctx, events[0])
	}()
	blob, err := c.Deliver(wire.OrderMessage{Token: "t", Order: "o"}, ResubmitEvery+8*time.Second)
	if blob != "the answer" {
		t.Fatalf("%q, %v after %v", blob, err, time.Since(start))
	}
	if took := time.Since(start); took > ResubmitEvery+5*time.Second {
		t.Fatalf("the answer of the 12th second came back after %v", took)
	}
}
