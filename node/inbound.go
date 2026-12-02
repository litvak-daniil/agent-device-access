package node

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/nostr"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	maxOrderContent = 64 << 10
	seenEventsKept  = 4096
)

type route struct {
	nostr string
	event string
}

type workItem struct {
	msg   wire.OrderMessage
	route route
	relay string
}

// Each relay's read loop calls deliver, so a flooding relay holds up only its own connection. An event is verified
// before its id counts as seen, so that an altered copy cannot take the id of the real one.
type inbound struct {
	ownNostr    string
	x25519      *ecdh.PrivateKey
	ownerKey    ed25519.PublicKey
	self        wire.HostEntry
	revocations *Revocations
	clock       *clock.Clock
	work        chan<- workItem
	drops       *dropLog

	mu   sync.Mutex
	seen *seenSet
	// inFlight drops copies of an order still queued or running, so a long order is not answered once per copy.
	inFlight map[string]bool
}

func newInbound(ownNostr string, x25519 *ecdh.PrivateKey, ownerKey ed25519.PublicKey, self wire.HostEntry, revocations *Revocations,
	clk *clock.Clock, work chan<- workItem, drops *dropLog) *inbound {
	return &inbound{
		ownNostr: ownNostr, x25519: x25519, ownerKey: ownerKey, self: self, revocations: revocations, clock: clk, work: work, drops: drops,
		seen: newSeenSet(seenEventsKept), inFlight: map[string]bool{},
	}
}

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
		return
	}
	msg, err := in.openOrder(e)
	if err != nil {
		in.drops.drop(relay, err.Error())
		return
	}
	// Checks 0, 1 and 4 of Node.Handle, which need no clock. The channel answers nothing to an order that fails them
	// (E16, E31): anyone who reads the device record can seal one to the node, and a pass is no secret (it stays with a
	// former member, in a log, in a commit), so in the queue such an order would take the place of one its sender
	// signed while the work loop is busy.
	peeked, valid := wire.PeekOrder(msg.Order)
	if !valid {
		in.drops.drop(relay, "an order without a valid id, kind and reply key")
		return
	}
	token, signed := openToken(in.ownerKey, msg.Token)
	if !signed {
		in.drops.drop(relay, "a token the owner key did not sign")
		return
	}
	order, signedBySender := openOrderOfPass(token, msg.Order)
	if !signedBySender {
		in.drops.drop(relay, "an order the sender key of its token did not sign")
		return
	}
	// The refusals of checks 2, 3, 6 and 8 are answered ("token expired" tells a sender to get a new pass; "host not in
	// token" also goes to a pass that names this device under an old name), and a repeat outside the window still gets
	// its stored answer, so such an order is not dropped: it may take at most half of the queue, so that orders a former
	// member signed under his expired or revoked pass, orders under any pass of another device, or a sender's recorded
	// orders rewrapped after their window cannot crowd out this device's orders. The read loops of several relays may
	// pass this test at once: the half grows by one per relay.
	if refused := in.refusedLater(token, order); refused != "" && len(in.work) >= ordersQueued/2 {
		in.drops.drop(relay, fmt.Sprintf("an order %s, with %d orders waiting", refused, ordersQueued/2))
		return
	}
	// The id is unverified, used only to spot a copy still in flight.
	if !in.markInFlight(peeked.ID) {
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

// refusedLater says why the full checks will refuse the order at check 2, 3, 6 or 8 (or answer it as a repeat outside
// its window), or is "". The time is judged only once the clock's sources agree: until then the local clock may be far
// off, and orders wait in the queue unchecked (E18).
func (in *inbound) refusedLater(token wire.Token, order wire.Order) string {
	settled := in.clock.Settled()
	now := unixSeconds(in.clock)
	switch {
	case !slices.Contains(token.Hosts, in.self):
		return "under a pass for another device"
	case in.revocations.Has(token.Jti):
		return "under a revoked pass"
	case settled && token.Exp <= now:
		return "under an expired pass"
	case settled && (order.IssuedAt < now-maxOrderAgeS || order.IssuedAt > now+maxOrderFutureS):
		return "issued outside the order window"
	}
	return ""
}

func (in *inbound) firstSeen(id string) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.seen.add(id)
}

func (in *inbound) markInFlight(id string) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.inFlight[id] {
		return false
	}
	in.inFlight[id] = true
	return true
}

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

type seenSet struct {
	ids  map[string]bool
	ring []string
	next int
}

func newSeenSet(size int) *seenSet {
	return &seenSet{ids: map[string]bool{}, ring: make([]string, size)}
}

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

// Anyone who knows the node's Nostr key can send it events, so drops are logged at most once a minute after the first.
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
