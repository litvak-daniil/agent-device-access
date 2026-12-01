package node

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/litvak-daniil/agent-device-access/envelope"
	"github.com/litvak-daniil/agent-device-access/nostr"

	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	// maxOrderContent caps the content of an order event: the CLI sends order messages of at most ChunkBytes.
	maxOrderContent  = 64 << 10
	seenEventsKept   = 4096
	dialTimeout      = 15 * time.Second
	subscribeTimeout = 15 * time.Second
	publishTimeout   = 15 * time.Second
	reconnectStart   = time.Second
	reconnectMax     = time.Minute
	// upLongEnough: only a connection that stayed up this long resets the backoff, so a relay that closes right
	// after EOSE is not dialled again every second.
	upLongEnough     = 30 * time.Second
	rateLimitedPause = 10 * time.Second
	bannedPause      = 5 * time.Minute
	// pendingFor: an answer no relay took is dropped after this; the sender's next copy of the order gets it again.
	pendingFor   = 10 * time.Minute
	pendingLimit = 256
	retryPending = 5 * time.Second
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

// route is where an answer goes: the Nostr key that signed the order event, and that event's id.
type route struct {
	nostr string
	event string
}

type workItem struct {
	msg   wire.OrderMessage
	route route
	relay string // the relay that delivered the event, for the drop log
}

type pendingAnswer struct {
	orderID string
	events  []nostr.Event
	until   time.Time
}

// relayState is one relay of NOSTR_RELAYS: its connection while subscribed, a pause after it refused events, and
// whether it is still sending an earlier answer.
type relayState struct {
	conn        *nostr.Conn
	pausedUntil time.Time
	why         string
	busy        bool
}

// Link is the node's side of the channel (CONTRACT.md, "Channel"): a subscription for order events on every relay,
// one order run at a time, answers published to every relay.
type Link struct {
	node     *Node
	ownNostr string

	mu     sync.Mutex
	relays map[string]*relayState

	incoming chan incomingEvent
	work     chan workItem
	seen     *seenSet
	drops    dropLog

	// inFlight holds the ids of orders queued or running: a sender's copies of an order that still runs are dropped,
	// so that a long order is not answered once per copy.
	inFlightMu sync.Mutex
	inFlight   map[string]bool

	pendingMu sync.Mutex
	pending   []pendingAnswer
	wake      chan struct{}

	// repeated holds when the channel last answered a repeat of each order (workLoop only).
	repeated map[string]time.Time
}

type incomingEvent struct {
	relay string
	event nostr.Event
}

func newLink(node *Node) *Link {
	relays := map[string]*relayState{}
	for _, url := range node.cfg.Relays {
		relays[url] = &relayState{}
	}
	return &Link{
		node:     node,
		ownNostr: nostr.PubKeyHex(node.transport.Nostr),
		relays:   relays,
		incoming: make(chan incomingEvent, 256),
		work:     make(chan workItem, ordersQueued),
		seen:     newSeenSet(seenEventsKept),
		inFlight: map[string]bool{},
		wake:     make(chan struct{}, 1),
		repeated: map[string]time.Time{},
	}
}

func (l *Link) start() {
	for _, url := range l.node.cfg.Relays {
		go l.relayLoop(url)
	}
	go l.incomingLoop()
	go l.workLoop()
	go l.flushLoop()
}

// up: at least one relay holds the node's subscription.
func (l *Link) up() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, state := range l.relays {
		if state.conn != nil {
			return true
		}
	}
	return false
}

// relaysUp says for every relay whether it holds the node's subscription now.
func (l *Link) relaysUp() map[string]bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	states := map[string]bool{}
	for url, state := range l.relays {
		states[url] = state.conn != nil
	}
	return states
}

func (l *Link) ordersFilter() map[string]any {
	return map[string]any{"kinds": []int{wire.OrderKind}, "#p": []string{l.ownNostr}, "limit": 0}
}

// relayLoop keeps the subscription on one relay: connect, subscribe, read until the connection ends, back off
// 1 s doubling to 60 s (with jitter) after every failure and after a connection that ended within upLongEnough.
func (l *Link) relayLoop(url string) {
	backoff := reconnectStart
	outage := outageLog{what: "channel " + url}
	for {
		conn, err := l.connect(url)
		if err != nil {
			outage.failed(err, time.Now())
			time.Sleep(jittered(backoff))
			backoff = min(2*backoff, reconnectMax)
			continue
		}
		outage.succeeded(time.Now())
		l.setConn(url, conn)
		upSince := time.Now()
		<-conn.Done()
		l.setConn(url, nil)
		outage.failed(fmt.Errorf("the connection ended: %v", conn.Err()), time.Now())
		if time.Since(upSince) >= upLongEnough {
			backoff = reconnectStart
		}
		time.Sleep(jittered(backoff))
		backoff = min(2*backoff, reconnectMax)
	}
}

func (l *Link) connect(url string) (*nostr.Conn, error) {
	handlers := nostr.Handlers{
		Event: func(_ string, e nostr.Event) { l.incoming <- incomingEvent{relay: url, event: e} },
		Notice: func(text string) {
			log.Printf("channel %s: NOTICE %q", url, text)
		},
		Closed: func(conn *nostr.Conn, sub, reason string) {
			log.Printf("channel %s: the relay closed subscription %q: %q; reconnecting", url, sub, reason)
			conn.Close()
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	conn, err := nostr.Dial(ctx, url, handlers, func(date string) { l.node.clock.Observe(url, date) })
	if err != nil {
		return nil, err
	}
	subscribeCtx, cancelSubscribe := context.WithTimeout(context.Background(), subscribeTimeout)
	defer cancelSubscribe()
	if err := conn.Subscribe(subscribeCtx, "orders", l.ordersFilter()); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (l *Link) setConn(url string, conn *nostr.Conn) {
	l.mu.Lock()
	l.relays[url].conn = conn
	l.mu.Unlock()
	if conn != nil {
		l.poke()
	}
}

func (l *Link) poke() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// incomingLoop checks every event a relay delivers and queues the orders. An event is checked before its id counts
// as seen, so that an altered copy cannot take the id of the real one.
func (l *Link) incomingLoop() {
	for in := range l.incoming {
		e := in.event
		if err := e.Verify(); err != nil {
			l.drops.drop(in.relay, "the event does not verify")
			continue
		}
		if e.Kind != wire.OrderKind || !hasTag(e, "p", l.ownNostr) {
			l.drops.drop(in.relay, "not an order event for this node")
			continue
		}
		if !l.seen.add(e.ID) {
			continue // the same event through another relay, or again
		}
		msg, err := l.openOrder(e)
		if err != nil {
			l.drops.drop(in.relay, err.Error())
			continue
		}
		peeked, _ := wire.PeekOrder(msg.Order) // unverified: only to recognize a copy of an order still in flight
		if peeked.ID != "" && !l.markInFlight(peeked.ID) {
			l.drops.drop(in.relay, "a copy of an order still queued or running")
			continue
		}
		select {
		case l.work <- workItem{msg: msg, route: route{nostr: e.PubKey, event: e.ID}, relay: in.relay}:
		default:
			l.clearInFlight(peeked.ID)
			l.drops.drop(in.relay, fmt.Sprintf("%d orders already wait", ordersQueued))
		}
	}
}

// markInFlight reports whether the id was not in flight, and marks it.
func (l *Link) markInFlight(id string) bool {
	l.inFlightMu.Lock()
	defer l.inFlightMu.Unlock()
	if l.inFlight[id] {
		return false
	}
	l.inFlight[id] = true
	return true
}

func (l *Link) clearInFlight(id string) {
	l.inFlightMu.Lock()
	defer l.inFlightMu.Unlock()
	delete(l.inFlight, id)
}

func (l *Link) openOrder(e nostr.Event) (wire.OrderMessage, error) {
	var msg wire.OrderMessage
	if len(e.Content) > maxOrderContent {
		return msg, fmt.Errorf("the content is over %d characters", maxOrderContent)
	}
	sealed, err := base64.StdEncoding.DecodeString(e.Content)
	if err != nil {
		return msg, errors.New("the content is not base64")
	}
	plaintext, err := envelope.Open(l.node.transport.X25519, sealed)
	if err != nil {
		return msg, errors.New("the envelope does not open")
	}
	if err := json.Unmarshal(plaintext, &msg); err != nil {
		return msg, errors.New(`the plaintext is not {"token": <string>, "order": <string>}`)
	}
	return msg, nil
}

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
			l.clearInFlight(handled.orderID)
			continue // Handle logged the refusal
		}
		if handled.repeat {
			if why := l.repeatRefused(handled, time.Now()); why != "" {
				l.clearInFlight(handled.orderID)
				l.drops.drop(item.relay, why)
				continue
			}
			logRepeat(handled.orderID)
		}
		events, err := l.answerEvents(handled, item.route)
		l.clearInFlight(handled.orderID)
		if err != nil {
			log.Printf("answer for %q not sent: %v", handled.orderID, err)
			continue
		}
		l.addPending(pendingAnswer{orderID: handled.orderID, events: events, until: time.Now().Add(pendingFor)})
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
	pieces := split([]byte(handled.answer), wire.ChunkBytes)
	events := make([]nostr.Event, len(pieces))
	for i, piece := range pieces {
		sealed, err := envelope.Seal(replyKey, piece)
		if err != nil {
			return nil, err
		}
		tags := [][]string{{"p", to.nostr}, {"e", to.event}}
		if len(pieces) > 1 {
			tags = append(tags, []string{"chunk", strconv.Itoa(i), strconv.Itoa(len(pieces))})
		}
		events[i] = nostr.Event{CreatedAt: l.node.clock.Now().Unix(), Kind: wire.AnswerKind, Tags: tags, Content: base64.StdEncoding.EncodeToString(sealed)}
		if err := events[i].Sign(l.node.transport.Nostr); err != nil {
			return nil, err
		}
	}
	return events, nil
}

func split(data []byte, size int) [][]byte {
	var pieces [][]byte
	for len(data) > size {
		pieces = append(pieces, data[:size])
		data = data[size:]
	}
	return append(pieces, data)
}

// addPending queues an answer for the relays; one answer per order waits at a time.
func (l *Link) addPending(item pendingAnswer) {
	l.pendingMu.Lock()
	for _, waiting := range l.pending {
		if waiting.orderID == item.orderID {
			l.pendingMu.Unlock()
			return
		}
	}
	l.pending = append(l.pending, item)
	if over := len(l.pending) - pendingLimit; over > 0 {
		for _, dropped := range l.pending[:over] {
			log.Printf("answer for %q dropped: %d answers wait for a relay; the sender's next copy of the order gets it again", dropped.orderID, pendingLimit)
		}
		l.pending = l.pending[over:]
	}
	l.pendingMu.Unlock()
	l.poke()
}

func (l *Link) pendingHead() (pendingAnswer, bool) {
	l.pendingMu.Lock()
	defer l.pendingMu.Unlock()
	if len(l.pending) == 0 {
		return pendingAnswer{}, false
	}
	return l.pending[0], true
}

func (l *Link) popPending() {
	l.pendingMu.Lock()
	defer l.pendingMu.Unlock()
	l.pending = l.pending[1:]
}

// flushLoop publishes the oldest answer until a relay takes all its events, one answer at a time.
func (l *Link) flushLoop() {
	outage := outageLog{what: "answer delivery"}
	for {
		item, ok := l.pendingHead()
		if !ok {
			<-l.wake
			continue
		}
		if time.Now().After(item.until) {
			log.Printf("answer for %q dropped: no relay took it for %v; the sender's next copy of the order gets it again", item.orderID, pendingFor)
			l.popPending()
			continue
		}
		delivered, report := l.publishEverywhere(item.events)
		if delivered {
			outage.succeeded(time.Now())
			log.Printf("answer for %q sent in %d events: %s", item.orderID, len(item.events), report)
			l.popPending()
			continue
		}
		outage.failed(fmt.Errorf("answer for %q: %s", item.orderID, report), time.Now())
		select {
		case <-l.wake:
		case <-time.After(retryPending):
		}
	}
}

// publishEverywhere sends the events to every connected relay that is not paused or still sending an earlier answer,
// each relay on its own. The answer is delivered as soon as one relay took every event: the node goes on to the next
// answer and the other relays finish in the background, so a relay that takes events and never answers OK holds one
// answer at a time and slows none (third review, finding 4). A relay that answers "rate-limited" or "banned" is paused.
func (l *Link) publishEverywhere(events []nostr.Event) (bool, string) {
	l.mu.Lock()
	targets := map[string]*nostr.Conn{}
	var skipped []string
	now := time.Now()
	for url, state := range l.relays {
		switch {
		case state.conn == nil:
			skipped = append(skipped, url+": not connected")
		case now.Before(state.pausedUntil):
			skipped = append(skipped, fmt.Sprintf("%s: paused for %v after %q", url, state.pausedUntil.Sub(now).Round(time.Second), state.why))
		case state.busy:
			skipped = append(skipped, url+": still sending an earlier answer")
		default:
			targets[url] = state.conn
			state.busy = true
		}
	}
	l.mu.Unlock()

	type published struct {
		url    string
		took   bool
		report string
	}
	results := make(chan published, len(targets)) // buffered: a relay that finishes after the answer was delivered does not block
	for url, conn := range targets {
		go func() {
			took, report := l.publishTo(url, conn, events)
			l.mu.Lock()
			l.relays[url].busy = false
			l.mu.Unlock()
			results <- published{url, took, report}
			l.poke() // an answer that waited for a busy relay is tried again
		}()
	}
	reports := skipped
	for sending := len(targets); sending > 0; sending-- {
		result := <-results
		reports = append(reports, result.url+": "+result.report)
		if result.took {
			if sending > 1 {
				reports = append(reports, fmt.Sprintf("%d more still sending", sending-1))
			}
			return true, strings.Join(reports, "; ")
		}
	}
	return false, strings.Join(reports, "; ")
}

func (l *Link) publishTo(url string, conn *nostr.Conn, events []nostr.Event) (bool, string) {
	for i, e := range events {
		ctx, cancel := context.WithTimeout(context.Background(), publishTimeout)
		ok, err := conn.Publish(ctx, e)
		cancel()
		if err != nil {
			return false, fmt.Sprintf("event %d of %d: %v", i+1, len(events), err)
		}
		if !ok.Accepted {
			l.pauseIfAsked(url, ok.Message)
			return false, fmt.Sprintf("event %d of %d refused: %q", i+1, len(events), ok.Message)
		}
	}
	return true, "taken"
}

// pauseIfAsked: NIP-01 machine-readable prefixes "rate-limited:" and a ban the relay names (relay.damus.io answered
// "banned: too many rate-limit violations" in the probe of 2026-11-20).
func (l *Link) pauseIfAsked(url, message string) {
	var pause time.Duration
	switch {
	case strings.HasPrefix(message, "rate-limited"):
		pause = rateLimitedPause
	case strings.HasPrefix(message, "banned"):
		pause = bannedPause
	default:
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.relays[url].pausedUntil, l.relays[url].why = time.Now().Add(pause), message
}

func hasTag(e nostr.Event, name, value string) bool {
	for _, tag := range e.Tags {
		if len(tag) >= 2 && tag[0] == name && tag[1] == value {
			return true
		}
	}
	return false
}

func jittered(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64()))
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
