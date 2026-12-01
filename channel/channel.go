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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/nostr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	ResubmitEvery = 10 * time.Second
	relayTimeout  = 15 * time.Second
	subscription  = "answers"
)

// ErrNoAnswer: no answer arrived within the sender's patience.
var ErrNoAnswer = errors.New("no answer")

// Channel holds the connections of one call to the relays of one device.
type Channel struct {
	own      keys.Transport
	ownNostr string
	device   records.Device
	events   chan nostr.Event
	closed   chan struct{} // closed by Close: no Deliver reads events any more

	mu       sync.Mutex
	conns    map[string]*nostr.Conn
	failures map[string]string
	dialing  map[string]bool // relays a redial is under way for (reconnectLost)
}

// Open connects and subscribes on every relay of the device at once; at least one must take the subscription.
func Open(own keys.Transport, device records.Device) (*Channel, error) {
	c := &Channel{
		own: own, ownNostr: nostr.PubKeyHex(own.Nostr), device: device, events: make(chan nostr.Event, 4096),
		closed: make(chan struct{}), conns: map[string]*nostr.Conn{}, failures: map[string]string{}, dialing: map[string]bool{},
	}
	var wg sync.WaitGroup
	for _, relay := range device.Relays {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.subscribe(context.Background(), relay)
		}()
	}
	wg.Wait()
	if len(c.conns) == 0 {
		return nil, fmt.Errorf("no relay of the device took the subscription: %s", c.failuresText())
	}
	return c, nil
}

// subscribe dials the relay and subscribes, within relayTimeout and ctx.
func (c *Channel) subscribe(ctx context.Context, relay string) {
	handlers := nostr.Handlers{
		Event: func(_ string, e nostr.Event) {
			select {
			case c.events <- e:
			case <-c.closed:
			}
		},
		// A connection whose subscription the relay ended holds no live one: closing it lets reconnectLost
		// subscribe again.
		Closed: func(conn *nostr.Conn, _, _ string) { conn.Close() },
	}
	ctx, cancel := context.WithTimeout(ctx, relayTimeout)
	defer cancel()
	conn, err := nostr.Dial(ctx, relay, handlers, nil)
	if err == nil {
		if err = conn.Subscribe(ctx, subscription, nostr.Filter(nostr.AnswerKind, c.ownNostr)); err != nil {
			conn.Close()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.dialing, relay)
	if err != nil {
		c.failures[relay] = err.Error()
		return
	}
	select {
	case <-c.closed: // a redial that outlived Close
		conn.Close()
		return
	default:
	}
	delete(c.failures, relay)
	c.conns[relay] = conn
}

// Close ends the connections, all at once and outside the lock: a silent relay holds its Close for seconds. A relay's
// read loop that waits to hand Deliver an event is let go.
func (c *Channel) Close() {
	c.mu.Lock()
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	conns := slices.Collect(maps.Values(c.conns))
	c.mu.Unlock()
	var wg sync.WaitGroup
	for _, conn := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn.Close()
		}()
	}
	wg.Wait()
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
	if len(plaintext) > nostr.ChunkBytes {
		return "", fmt.Errorf("the order is %d bytes, over the %d an event carries", len(plaintext), nostr.ChunkBytes)
	}
	got := &answers{orderEvents: map[string]bool{}, pieces: map[string]map[int][]byte{}, seen: map[[32]byte]bool{}, dropped: map[string]int{}}
	event, err := c.orderEvent(plaintext, got)
	if err != nil {
		return "", err
	}
	if err := c.publish(context.Background(), event); err != nil {
		return "", err
	}
	deadline := time.Now().Add(patience)
	// The redials and the resubmits run beside the wait and end with it: a relay that hangs holds up nothing.
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	resubmitAt := time.Now().Add(ResubmitEvery)
	var failedMu sync.Mutex
	var lastPublishErr error
	for time.Now().Before(deadline) {
		select {
		case event := <-c.events:
			if blob, done := c.take(event, got); done {
				return blob, nil
			}
		case <-time.After(200 * time.Millisecond):
		}
		if time.Now().After(resubmitAt) {
			redialed := c.reconnectLost(ctx)
			again, err := c.orderEvent(plaintext, got)
			if err != nil {
				return "", err
			}
			go func() {
				// A later copy no relay takes leaves the wait running; the last such failure is reported with the timeout.
				err := c.publish(ctx, again)
				if err != nil && redialed != nil {
					// No relay was connected: the copy goes out once the redials are over, to the relays they brought back.
					select {
					case <-redialed:
						err = c.publish(ctx, again)
					case <-ctx.Done():
					}
				}
				if err != nil && ctx.Err() == nil {
					failedMu.Lock()
					lastPublishErr = err
					failedMu.Unlock()
				}
			}()
			resubmitAt = time.Now().Add(ResubmitEvery)
		}
	}
	c.mu.Lock()
	relays := slices.Sorted(maps.Keys(c.conns))
	c.mu.Unlock()
	failedMu.Lock()
	defer failedMu.Unlock()
	resubmitted := ""
	if lastPublishErr != nil {
		resubmitted = "; the last resubmit failed: " + lastPublishErr.Error()
	}
	return "", fmt.Errorf("%w within %v through %s; %s%s; a device that is offline, or cannot check the pass against its owner key, answers nothing",
		ErrNoAnswer, patience, strings.Join(relays, ", "), got.droppedText(), resubmitted)
}

// orderEvent is a fresh order event (a new envelope, so a new id); its id is one of the order's own, which take then
// ignores. Deliver's own goroutine calls it, the only one that touches got.
func (c *Channel) orderEvent(plaintext []byte, got *answers) (nostr.Event, error) {
	event, err := nostr.OrderEvent(c.own.Nostr, time.Now().Unix(), c.device.Nostr, c.device.X25519, plaintext)
	if err == nil {
		got.orderEvents[event.ID] = true
	}
	return event, err
}

// publish sends the event to every connected relay and returns as soon as one took it: a relay that takes events and
// never answers OK holds up nothing (CONTRACT.md E25); the others finish in the background, each within relayTimeout
// and ctx. It fails when no relay took the copy.
func (c *Channel) publish(ctx context.Context, event nostr.Event) error {
	c.mu.Lock()
	conns := make(map[string]*nostr.Conn, len(c.conns))
	for relay, conn := range c.conns {
		conns[relay] = conn
	}
	c.mu.Unlock()
	refusals := make(chan string, len(conns)) // "" when the relay took it; buffered, so a late relay does not block
	for relay, conn := range conns {
		go func() {
			ctx, cancel := context.WithTimeout(ctx, relayTimeout)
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
	if len(reports) == 0 {
		reports = append(reports, "no relay is connected")
	}
	sort.Strings(reports)
	return fmt.Errorf("no relay took the order: %s", strings.Join(reports, "; "))
}

// reconnectLost subscribes again, in the background, on every relay of the device that holds no live subscription:
// one whose connection ended, and one that failed before, also when it failed at the last tick. A relay that is
// being dialed already is left to that dial. The dials end with ctx. The channel it returns is closed when the dials
// it started are over; nil when it started none.
func (c *Channel) reconnectLost(ctx context.Context) <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	var wg sync.WaitGroup
	for _, relay := range c.device.Relays {
		if c.dialing[relay] {
			continue
		}
		if conn, held := c.conns[relay]; held {
			select {
			case <-conn.Done():
				delete(c.conns, relay)
			default:
				continue
			}
		}
		c.dialing[relay] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.subscribe(ctx, relay)
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	return done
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
	case e.Kind != nostr.AnswerKind || first(e.Tag("p")) != c.ownNostr:
		got.dropped["events that are not answers to this sender"]++
		return "", false
	case !got.orderEvents[first(e.Tag("e"))]:
		got.dropped["answers to other orders"]++
		return "", false
	}
	piece, err := nostr.OpenContent(c.own.X25519, e.Content)
	switch {
	case errors.Is(err, nostr.ErrContentNotBase64):
		got.dropped["answer events that are not base64"]++
		return "", false
	case err != nil:
		got.dropped["answer events that do not open with this sender's key"]++
		return "", false
	}
	index, count, ok := nostr.Chunk(e)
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

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
