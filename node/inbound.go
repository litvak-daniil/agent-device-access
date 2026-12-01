package node

import (
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/litvak-daniil/agent-device-access/nostr"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	// maxOrderContent caps the content of an order event: the CLI sends order messages of at most ChunkBytes.
	maxOrderContent = 64 << 10
	seenEventsKept  = 4096
)

// route is where an answer goes: the Nostr key that signed the order event, and that event's id.
type route struct {
	nostr string
	event string
}

// workItem is an order that inbound hands to the work loop.
type workItem struct {
	msg   wire.OrderMessage
	route route
	relay string // the relay that delivered the event, for the drop log
}

// inbound checks every event the relays deliver and queues the orders for the work loop (CONTRACT.md, "Channel" 7.1).
// Each relay's read loop calls deliver, so a relay's events are checked in that relay's own goroutine: a relay that
// floods the node holds up its own connection and not the orders that arrive through another relay. An event is
// checked before its id counts as seen, so that an altered copy cannot take the id of the real one (E3).
type inbound struct {
	ownNostr string
	x25519   *ecdh.PrivateKey
	work     chan<- workItem
	drops    *dropLog

	mu   sync.Mutex
	seen *seenSet
	// inFlight holds the ids of orders queued or running: a sender's copies of an order that still runs are dropped,
	// so that a long order is not answered once per copy (E17).
	inFlight map[string]bool
}

func newInbound(ownNostr string, x25519 *ecdh.PrivateKey, work chan<- workItem, drops *dropLog) *inbound {
	return &inbound{
		ownNostr: ownNostr, x25519: x25519, work: work, drops: drops,
		seen: newSeenSet(seenEventsKept), inFlight: map[string]bool{},
	}
}

// deliver drops an event that is not an order for this node, or a copy of one already seen or still in flight, and
// queues the others. A relay's read loop calls it for every event.
func (in *inbound) deliver(relay string, e nostr.Event) {
	if err := e.Verify(); err != nil {
		in.drops.drop(relay, "the event does not verify")
		return
	}
	if e.Kind != nostr.OrderKind || !hasTag(e, "p", in.ownNostr) {
		in.drops.drop(relay, "not an order event for this node")
		return
	}
	if !in.firstSeen(e.ID) {
		return // the same event through another relay, or again
	}
	msg, err := in.openOrder(e)
	if err != nil {
		in.drops.drop(relay, err.Error())
		return
	}
	// Unverified: only to recognize a copy of an order still in flight. An order without a valid id goes on to the
	// node, which refuses it (check 0); it is not tracked.
	peeked, valid := wire.PeekOrder(msg.Order)
	if valid && !in.markInFlight(peeked.ID) {
		in.drops.drop(relay, "a copy of an order still queued or running")
		return
	}
	select {
	case in.work <- workItem{msg: msg, route: route{nostr: e.PubKey, event: e.ID}, relay: relay}:
	default:
		in.done(peeked.ID)
		in.drops.drop(relay, fmt.Sprintf("%d orders already wait", ordersQueued))
	}
}

func (in *inbound) firstSeen(id string) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.seen.add(id)
}

// markInFlight reports whether the id was not in flight, and marks it.
func (in *inbound) markInFlight(id string) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.inFlight[id] {
		return false
	}
	in.inFlight[id] = true
	return true
}

// done: the order is no longer queued or running, so a later copy is checked again.
func (in *inbound) done(id string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	delete(in.inFlight, id)
}

func (in *inbound) openOrder(e nostr.Event) (wire.OrderMessage, error) {
	var msg wire.OrderMessage
	if len(e.Content) > maxOrderContent {
		return msg, fmt.Errorf("the content is over %d characters", maxOrderContent)
	}
	plaintext, err := nostr.OpenContent(in.x25519, e.Content)
	if err != nil {
		return msg, err
	}
	if err := json.Unmarshal(plaintext, &msg); err != nil {
		return msg, errors.New(`the plaintext is not {"token": <string>, "order": <string>}`)
	}
	return msg, nil
}

func hasTag(e nostr.Event, name, value string) bool {
	for _, tag := range e.Tags {
		if len(tag) >= 2 && tag[0] == name && tag[1] == value {
			return true
		}
	}
	return false
}

// seenSet remembers the last ids added, so the copies of one event from several relays are handled once.
type seenSet struct {
	ids  map[string]bool
	ring []string
	next int
}

func newSeenSet(size int) *seenSet {
	return &seenSet{ids: map[string]bool{}, ring: make([]string, size)}
}

// add reports whether the id is new.
func (s *seenSet) add(id string) bool {
	if s.ids[id] {
		return false
	}
	delete(s.ids, s.ring[s.next])
	s.ring[s.next] = id
	s.next = (s.next + 1) % len(s.ring)
	s.ids[id] = true
	return true
}

// dropLog logs events the node drops: anyone who knows the node's Nostr key can send it events, so the first drop is
// logged at once and later ones at most once a minute, counted by reason.
type dropLog struct {
	mu     sync.Mutex
	counts map[string]int
	logged time.Time
}

func (d *dropLog) drop(relay, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.counts == nil {
		d.counts = map[string]int{}
	}
	d.counts[relay+": "+reason]++
	if time.Since(d.logged) < time.Minute {
		return
	}
	log.Printf("channel: events dropped since the last such line: %v", d.counts)
	d.counts, d.logged = map[string]int{}, time.Now()
}
