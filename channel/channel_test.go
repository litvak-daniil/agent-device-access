package channel

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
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
