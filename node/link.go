package node

import (
	"crypto/ecdh"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/litvak-daniil/agent-device-access/nostr"

	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	ordersQueued = 64
	// Anyone can rewrap a recorded order event as a repeat; half of channel.ResubmitEvery never drops a sender's copy.
	repeatAnswerEvery = 5 * time.Second
	// No sender waits longer than the order's window plus the longest patience (exec timeout_s + 30 s).
	repeatAnswerFor = (maxOrderAgeS + execMaxTimeoutS + 30) * time.Second
	// A refusal that is not stored (Node checks 2-3, an order issued more than repeatAnswerFor ago) is never a repeat,
	// so the limit above does not hold it: anyone who recorded an order event can wrap it again and again. The channel
	// publishes refusalBurst of them at once, then one per refusalEvery; a sender's next copy, 10 s on, gets one. The
	// refusals of orders issued more than repeatAnswerFor ago, which anyone can replay, have a budget of their own,
	// so that they cannot use up the one the answers of checks 2-3 to a sender need.
	refusalBurst = 3
	refusalEvery = 5 * time.Second
)

// Link is the node's side of the channel: relays.go subscribes, inbound.go checks, workLoop runs, outbound.go answers.
type Link struct {
	node *Node
	pool *relayPool
	in   *inbound
	out  *outbound

	work  chan workItem
	drops dropLog

	// Touched by workLoop only.
	repeated      map[string]time.Time
	refusals      refusalBudget
	staleRefusals refusalBudget
}

// refusalBudget holds up to refusalBurst refusals and gains one every refusalEvery.
type refusalBudget struct {
	left    int
	countAt time.Time // when left was last brought up to date
}

func (b *refusalBudget) take(now time.Time) bool {
	if b.countAt.IsZero() {
		b.left, b.countAt = refusalBurst, now
	}
	if gained := int(now.Sub(b.countAt) / refusalEvery); gained > 0 {
		b.left = min(refusalBurst, b.left+gained)
		b.countAt = b.countAt.Add(time.Duration(gained) * refusalEvery)
	}
	if b.left == 0 {
		return false
	}
	b.left--
	return true
}

func newLink(node *Node) *Link {
	ownNostr := nostr.PubKeyHex(node.transport.Nostr)
	l := &Link{node: node, out: newOutbound(), work: make(chan workItem, ordersQueued), repeated: map[string]time.Time{}}
	l.in = newInbound(ownNostr, node.transport.X25519, node.cfg.OwnerKey, node.self(), node.revocations, node.clock, l.work, &l.drops)
	l.pool = newRelayPool(node.cfg.Relays, ownNostr, func(relay, date string) { node.clock.Observe(relay, date) }, l.in.deliver, l.out.poke)
	return l
}

func (l *Link) start() {
	l.pool.start()
	go l.workLoop()
	go l.out.flushLoop(l.pool.publishEverywhere)
}

func (l *Link) up() bool { return l.pool.up() }

func (l *Link) relaysUp() map[string]bool { return l.pool.relaysUp() }

// An answer no owner-signed token vouches for is not sent, or anyone who knows the node's keys could make it publish.
func (l *Link) workLoop() {
	if !l.node.clock.Settled() {
		log.Printf("channel: orders wait until two time sources agree on the time")
		l.node.clock.WaitSettled()
		log.Printf("channel: the time sources agree; orders run")
	}
	for item := range l.work {
		handled, err := l.node.Handle(item.msg, "nostr")
		if err != nil {
			log.Fatalf("order via the channel: cannot write the answer to disk: %v", err)
		}
		if !handled.send {
			l.in.done(handled.orderID)
			continue // Handle logged the refusal
		}
		budget, what := &l.refusals, "a refusal that is not stored"
		if handled.stale {
			budget, what = &l.staleRefusals, fmt.Sprintf("a refusal of an order issued more than %v ago", repeatAnswerFor)
		}
		if handled.notStored && !budget.take(time.Now()) {
			l.in.done(handled.orderID)
			l.drops.drop(item.relay, fmt.Sprintf("%s, over %d at once and one per %v", what, refusalBurst, refusalEvery))
			continue
		}
		if handled.repeat {
			if why := l.repeatRefused(handled, time.Now()); why != "" {
				l.in.done(handled.orderID)
				l.drops.drop(item.relay, why)
				continue
			}
			logRepeat(handled.orderID)
		}
		events, err := l.answerEvents(handled, item.route)
		l.in.done(handled.orderID)
		if err != nil {
			log.Printf("answer for %q not sent: %v", handled.orderID, err)
			continue
		}
		l.out.add(pendingAnswer{orderID: handled.orderID, events: events, until: time.Now().Add(pendingFor)})
	}
}

func (l *Link) repeatRefused(handled handledOrder, now time.Time) string {
	if l.node.now()-handled.issuedAt > repeatAnswerFor.Seconds() {
		return fmt.Sprintf("a repeat of an order issued more than %v ago", repeatAnswerFor)
	}
	for id, at := range l.repeated {
		if now.Sub(at) >= repeatAnswerEvery {
			delete(l.repeated, id)
		}
	}
	if _, recent := l.repeated[handled.orderID]; recent {
		return fmt.Sprintf("a repeat of an order whose repeat was answered less than %v ago", repeatAnswerEvery)
	}
	l.repeated[handled.orderID] = now
	return ""
}

func (l *Link) answerEvents(handled handledOrder, to route) ([]nostr.Event, error) {
	raw, err := wire.Unb64(handled.reply)
	if err != nil {
		return nil, errors.New("the order names no reply_x25519")
	}
	replyKey, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, errors.New("the order's reply_x25519 is not an X25519 key")
	}
	return nostr.AnswerEvents(l.node.transport.Nostr, l.node.clock.Now().Unix(), to.nostr, to.event, replyKey, []byte(handled.answer))
}
