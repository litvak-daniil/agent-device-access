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
	// ordersQueued: at most this many orders wait for the work loop (CONTRACT.md, "Channel" 7.1).
	ordersQueued = 64
	// repeatAnswerEvery: the channel answers a repeat of one order at most this often. Anyone who records an order
	// event on a relay can wrap its content in new events of his own key, and each one is a repeat; a sender
	// resubmits every 10 s (channel.ResubmitEvery), so half of that never drops a sender's copy.
	repeatAnswerEvery = 5 * time.Second
	// repeatAnswerFor: no sender waits for an order longer than its window (its clock may be maxOrderAgeS behind) plus
	// the longest patience (exec: timeout_s up to execMaxTimeoutS, plus 30 s; CONTRACT.md, "Senders" 4), so a repeat
	// of an older order is not answered on the channel.
	repeatAnswerFor = (maxOrderAgeS + execMaxTimeoutS + 30) * time.Second
)

// Link is the node's side of the channel (CONTRACT.md, "Channel"): a subscription for order events on every relay
// (relays.go), the events checked and the orders queued (inbound.go), one order run at a time (workLoop below), and
// the answers published to every relay (outbound.go).
type Link struct {
	node *Node
	pool *relayPool
	in   *inbound
	out  *outbound

	work  chan workItem // inbound queues orders here, workLoop runs them
	drops dropLog       // events and repeats the channel drops, from inbound and workLoop

	// repeated holds when the channel last answered a repeat of each order (workLoop only).
	repeated map[string]time.Time
}

func newLink(node *Node) *Link {
	ownNostr := nostr.PubKeyHex(node.transport.Nostr)
	l := &Link{node: node, out: newOutbound(), work: make(chan workItem, ordersQueued), repeated: map[string]time.Time{}}
	l.in = newInbound(ownNostr, node.transport.X25519, l.work, &l.drops)
	l.pool = newRelayPool(node.cfg.Relays, ownNostr, func(relay, date string) { node.clock.Observe(relay, date) }, l.in.deliver, l.out.poke)
	return l
}

func (l *Link) start() {
	l.pool.start()
	go l.workLoop()
	go l.out.flushLoop(l.pool.publishEverywhere)
}

// up: at least one relay holds the node's subscription.
func (l *Link) up() bool { return l.pool.up() }

// relaysUp says for every relay whether it holds the node's subscription now.
func (l *Link) relaysUp() map[string]bool { return l.pool.relaysUp() }

// workLoop runs queued orders one at a time and queues their answers. It starts once the clock's time sources have
// agreed, so that no order window is checked against a stale clock. An answer to an order no owner-signed token comes
// with is not sent: anyone who knows the node's keys could otherwise make it publish.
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

// repeatRefused says why the channel does not answer this repeat, "" when it does (and then marks it answered): a
// repeat of an order issued more than repeatAnswerFor ago, or of one whose repeat was answered within
// repeatAnswerEvery, is not answered.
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

// answerEvents seals the signed answer to the order's reply key, in pieces of ChunkBytes when it is longer.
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
