// Package channel is the sender's side of the channel (CONTRACT.md, "Channel" 8): one order message to one device
// through its Nostr relays, and the device's answer back, joined from its chunks.
//
// The sender subscribes for answer events addressed to its own Nostr key on every relay the device record names,
// publishes the order sealed to the device's X25519 key, and publishes a fresh copy every ResubmitEvery until an
// answer comes or its patience ends: ephemeral events reach only the subscriptions open at that moment, and the node
// answers a repeated order from its store without running it again.
package channel

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/litvak-daniil/agent-device-access/envelope"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/nostr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	maxChunks     = 64
	ResubmitEvery = 10 * time.Second
	relayTimeout  = 15 * time.Second
	subscription  = "answers"
)

// ErrNoAnswer: no answer arrived within the sender's patience.
var ErrNoAnswer = errors.New("no answer")

type incoming struct {
	relay string
	event nostr.Event
}

// Channel holds the connections of one call to the relays of one device.
type Channel struct {
	own      keys.Transport
	ownNostr string
	device   records.Device
	events   chan incoming

	mu       sync.Mutex
	conns    map[string]*nostr.Conn
	failures map[string]string
}

// Open connects and subscribes on every relay of the device at once; at least one must take the subscription.
func Open(own keys.Transport, device records.Device) (*Channel, error) {
	c := &Channel{
		own: own, ownNostr: nostr.PubKeyHex(own.Nostr), device: device, events: make(chan incoming, 4096),
		conns: map[string]*nostr.Conn{}, failures: map[string]string{},
	}
	var wg sync.WaitGroup
	for _, relay := range device.Relays {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.subscribe(relay)
		}()
	}
	wg.Wait()
	if len(c.conns) == 0 {
		return nil, fmt.Errorf("no relay of the device took the subscription: %s", c.failuresText())
	}
	return c, nil
}

func (c *Channel) subscribe(relay string) {
	handlers := nostr.Handlers{Event: func(_ string, e nostr.Event) { c.events <- incoming{relay: relay, event: e} }}
	ctx, cancel := context.WithTimeout(context.Background(), relayTimeout)
	defer cancel()
	conn, err := nostr.Dial(ctx, relay, handlers, nil)
	if err == nil {
		filter := map[string]any{"kinds": []int{wire.AnswerKind}, "#p": []string{c.ownNostr}, "limit": 0}
		if err = conn.Subscribe(ctx, subscription, filter); err != nil {
			conn.Close()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.failures[relay] = err.Error()
		return
	}
	delete(c.failures, relay)
	c.conns[relay] = conn
}

func (c *Channel) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, conn := range c.conns {
		conn.Close()
	}
}

func (c *Channel) failuresText() string {
	var parts []string
	for relay, reason := range c.failures {
		parts = append(parts, relay+": "+reason)
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

// answers collects the answer events of one order: the pieces per order event, and what was dropped and why.
type answers struct {
	orderEvents map[string]bool
	pieces      map[string]map[int][]byte
	seen        map[[32]byte]bool
	dropped     map[string]int
}

func (a *answers) droppedText() string {
	if len(a.dropped) == 0 {
		return "no event was dropped"
	}
	var parts []string
	for reason, count := range a.dropped {
		parts = append(parts, fmt.Sprintf("%d %s", count, reason))
	}
	sort.Strings(parts)
	return "dropped: " + strings.Join(parts, "; ")
}

// Deliver publishes the order and waits for the device's answer; it returns the signed answer blob, not yet checked.
func (c *Channel) Deliver(message wire.OrderMessage, patience time.Duration) (string, error) {
	plaintext, err := json.Marshal(message)
	if err != nil {
		return "", err
	}
	if len(plaintext) > wire.ChunkBytes {
		return "", fmt.Errorf("the order is %d bytes, over the %d an event carries", len(plaintext), wire.ChunkBytes)
	}
	got := &answers{orderEvents: map[string]bool{}, pieces: map[string]map[int][]byte{}, seen: map[[32]byte]bool{}, dropped: map[string]int{}}
	if err := c.publish(plaintext, got, true); err != nil {
		return "", err
	}
	deadline := time.Now().Add(patience)
	resubmitAt := time.Now().Add(ResubmitEvery)
	for time.Now().Before(deadline) {
		select {
		case in := <-c.events:
			if blob, done := c.take(in.event, got); done {
				return blob, nil
			}
		case <-time.After(200 * time.Millisecond):
		}
		if time.Now().After(resubmitAt) {
			c.reconnectLost()
			_ = c.publish(plaintext, got, false) // a later copy no relay takes leaves the wait running
			resubmitAt = time.Now().Add(ResubmitEvery)
		}
	}
	c.mu.Lock()
	relays := make([]string, 0, len(c.conns))
	for relay := range c.conns {
		relays = append(relays, relay)
	}
	c.mu.Unlock()
	sort.Strings(relays)
	return "", fmt.Errorf("%w within %v through %s; %s; a device that is offline, or cannot check the pass against its owner key, answers nothing",
		ErrNoAnswer, patience, strings.Join(relays, ", "), got.droppedText())
}

// publish sends a fresh order event (a new envelope, so a new id) to every connected relay and returns as soon as one
// took it: a relay that takes events and never answers OK holds up nothing (third review, finding 4); the others
// finish in the background. The first copy must be taken by one relay.
func (c *Channel) publish(plaintext []byte, got *answers, first bool) error {
	sealed, err := envelope.Seal(c.device.X25519, plaintext)
	if err != nil {
		return err
	}
	event := nostr.Event{CreatedAt: time.Now().Unix(), Kind: wire.OrderKind, Tags: [][]string{{"p", c.device.Nostr}}, Content: base64.StdEncoding.EncodeToString(sealed)}
	if err := event.Sign(c.own.Nostr); err != nil {
		return err
	}
	got.orderEvents[event.ID] = true
	c.mu.Lock()
	conns := make(map[string]*nostr.Conn, len(c.conns))
	for relay, conn := range c.conns {
		conns[relay] = conn
	}
	c.mu.Unlock()
	refusals := make(chan string, len(conns)) // "" when the relay took it; buffered, so a late relay does not block
	for relay, conn := range conns {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), relayTimeout)
			defer cancel()
			ok, err := conn.Publish(ctx, event)
			switch {
			case err != nil:
				refusals <- fmt.Sprintf("%s: %v", relay, err)
			case !ok.Accepted:
				refusals <- fmt.Sprintf("%s: refused: %s", relay, ok.Message)
			default:
				refusals <- ""
			}
		}()
	}
	var reports []string
	for range conns {
		refusal := <-refusals
		if refusal == "" {
			return nil
		}
		reports = append(reports, refusal)
	}
	if first {
		sort.Strings(reports)
		return fmt.Errorf("no relay took the order: %s", strings.Join(reports, "; "))
	}
	return nil
}

// reconnectLost subscribes again on every relay of the device that holds no live subscription: one whose
// connection ended, and one that failed before, also when it failed at the last tick.
func (c *Channel) reconnectLost() {
	c.mu.Lock()
	var lost []string
	for _, relay := range c.device.Relays {
		conn, held := c.conns[relay]
		if held {
			select {
			case <-conn.Done():
				delete(c.conns, relay)
			default:
				continue
			}
		}
		lost = append(lost, relay)
	}
	c.mu.Unlock()
	for _, relay := range lost {
		c.subscribe(relay)
	}
}

// take checks one event, opens it and files its piece; it returns the whole blob once every piece is in. Each
// distinct event is checked once; the copies from other relays are skipped.
func (c *Channel) take(e nostr.Event, got *answers) (string, bool) {
	copyKey := sha256.Sum256([]byte(e.ID + "|" + e.Sig + "|" + e.Content))
	if got.seen[copyKey] {
		return "", false
	}
	if err := e.Verify(); err != nil {
		got.dropped["events that do not verify"]++
		return "", false
	}
	got.seen[copyKey] = true
	switch {
	case e.PubKey != c.device.Nostr:
		got.dropped["events not signed by the device's Nostr key"]++
		return "", false
	case e.Kind != wire.AnswerKind || first(e.Tag("p")) != c.ownNostr:
		got.dropped["events that are not answers to this sender"]++
		return "", false
	case !got.orderEvents[first(e.Tag("e"))]:
		got.dropped["answers to other orders"]++
		return "", false
	}
	sealed, err := base64.StdEncoding.DecodeString(e.Content)
	if err != nil {
		got.dropped["answer events that are not base64"]++
		return "", false
	}
	piece, err := envelope.Open(c.own.X25519, sealed)
	if err != nil {
		got.dropped["answer events that do not open with this sender's key"]++
		return "", false
	}
	index, count, ok := chunk(e)
	if !ok {
		got.dropped["answer events with a bad chunk tag"]++
		return "", false
	}
	key := first(e.Tag("e")) + "/" + strconv.Itoa(count)
	if got.pieces[key] == nil {
		got.pieces[key] = map[int][]byte{}
	}
	got.pieces[key][index] = piece
	if len(got.pieces[key]) < count {
		return "", false
	}
	var joined []byte
	for i := range count {
		joined = append(joined, got.pieces[key][i]...)
	}
	return string(joined), true
}

// chunk is (index, count) of a chunked answer, (0, 1) of a whole one.
func chunk(e nostr.Event) (int, int, bool) {
	tag := e.Tag("chunk")
	if tag == nil {
		return 0, 1, true
	}
	if len(tag) < 2 {
		return 0, 0, false
	}
	index, err1 := strconv.Atoi(tag[0])
	count, err2 := strconv.Atoi(tag[1])
	if err1 != nil || err2 != nil || index < 0 || index >= count || count > maxChunks {
		return 0, 0, false
	}
	return index, count, true
}

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
