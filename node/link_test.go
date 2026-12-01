package node

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/envelope"
	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/nostr"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// orderEvent is an order event as a sender publishes it: the order message sealed to the node's X25519 key.
func (r *rig) orderEvent(t *testing.T, signer *btcec.PrivateKey, msg wire.OrderMessage) nostr.Event {
	t.Helper()
	plaintext, _ := json.Marshal(msg)
	sealed, err := envelope.Seal(r.node.transport.X25519.PublicKey(), plaintext)
	if err != nil {
		t.Fatal(err)
	}
	e := nostr.Event{CreatedAt: int64(testNow), Kind: nostr.OrderKind, Tags: [][]string{{"p", nostr.PubKeyHex(r.node.transport.Nostr)}},
		Content: base64.StdEncoding.EncodeToString(sealed)}
	if err := e.Sign(signer); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestALongAnswerGoesOutInChunksThatReassemble(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node)
	handled, err := r.node.Handle(orderMessage(r.token(nil), r.order("long", map[string]any{"kind": "exec", "args": map[string]any{"cmd": sixtyKiBCommand}})), "nostr")
	if err != nil {
		t.Fatal(err)
	}
	events, err := link.answerEvents(handled, route{nostr: strings.Repeat("ab", 32), event: strings.Repeat("cd", 32)})
	if err != nil {
		t.Fatal(err)
	}
	want := (len(handled.answer) + nostr.ChunkBytes - 1) / nostr.ChunkBytes
	if len(events) != want || want < 2 {
		t.Fatalf("%d events for a %d-byte answer, want %d", len(events), len(handled.answer), want)
	}
	var joined bytes.Buffer
	for i, e := range events {
		if err := e.Verify(); err != nil || e.PubKey != nostr.PubKeyHex(r.node.transport.Nostr) || e.Kind != nostr.AnswerKind {
			t.Fatalf("event %d: %v", i, err)
		}
		if chunk := e.Tag("chunk"); len(chunk) != 2 || chunk[0] != strconv.Itoa(i) || chunk[1] != strconv.Itoa(len(events)) {
			t.Fatalf("event %d chunk tag %v", i, chunk)
		}
		if e.Tag("p")[0] != strings.Repeat("ab", 32) || e.Tag("e")[0] != strings.Repeat("cd", 32) {
			t.Fatalf("event %d tags %v", i, e.Tags)
		}
		sealed, _ := base64.StdEncoding.DecodeString(e.Content)
		piece, err := envelope.Open(r.reply, sealed)
		if err != nil || len(piece) > nostr.ChunkBytes {
			t.Fatalf("event %d: %d bytes, %v", i, len(piece), err)
		}
		joined.Write(piece)
	}
	var answer wire.Answer
	if joined.String() != handled.answer || wire.Open(r.node.pub, joined.String(), &answer) != nil || len(answer.Output) != 61440 {
		t.Fatalf("the pieces do not make the signed answer back")
	}
	short, _ := r.node.Handle(orderMessage(r.token(nil), r.order("short", nil)), "nostr")
	if events, _ := link.answerEvents(short, route{nostr: "aa", event: "bb"}); len(events) != 1 || events[0].Tag("chunk") != nil {
		t.Fatalf("a short answer: %d events", len(events))
	}
}

// TestAnAlteredCopyDoesNotTakeTheIDOfTheRealEvent: a relay that changes the content and keeps the id and the signature
// is caught by the event check, and the real event under that id is still taken afterwards.
func TestAnAlteredCopyDoesNotTakeTheIDOfTheRealEvent(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node)
	sender, _ := btcec.NewPrivateKey()
	real := r.orderEvent(t, sender, orderMessage(r.token(nil), r.order("real", nil)))
	altered := real
	altered.Content = "A" + real.Content[1:]
	forged := r.orderEvent(t, sender, orderMessage(r.token(nil), r.order("forged", nil)))
	forged.Tags = [][]string{{"p", strings.Repeat("0", 64)}} // addressed elsewhere: its signature no longer checks either
	link.in.deliver("wss://a", altered)
	link.in.deliver("wss://a", forged)
	link.in.deliver("wss://a", real)
	link.in.deliver("wss://b", real) // the same event through a second relay
	if len(link.work) != 1 {
		t.Fatalf("%d orders queued, want 1", len(link.work))
	}
	item := <-link.work
	if item.route.event != real.ID || item.route.nostr != real.PubKey {
		t.Fatalf("queued %+v", item.route)
	}
	if peeked, _ := wire.PeekOrder(item.msg.Order); peeked.ID != testID("real") {
		t.Fatalf("queued order %q", peeked.ID)
	}
}

// TestACopyOfAnOrderInFlightIsDropped: a sender's fresh copy (another event, the same order message) of an order that
// is still queued is not queued again, so a long order is answered once and not once per copy.
func TestACopyOfAnOrderInFlightIsDropped(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node)
	sender, _ := btcec.NewPrivateKey()
	message := orderMessage(r.token(nil), r.order("long", nil))
	first, second := r.orderEvent(t, sender, message), r.orderEvent(t, sender, message)
	link.in.deliver("wss://a", first)
	link.in.deliver("wss://a", second)
	if len(link.work) != 1 || first.ID == second.ID {
		t.Fatalf("%d orders queued for two copies, want 1", len(link.work))
	}
	close(link.work)
	link.workLoop()
	if len(link.in.inFlight) != 0 || len(link.out.pending) != 1 {
		t.Fatalf("after the order: in flight %v, pending %d", link.in.inFlight, len(link.out.pending))
	}
}

// TestNoAnswerIsSentForAnOrderNoOwnerTokenVouchesFor: anyone who knows the node's record can seal orders to it; the
// node answers none of those on the channel, so it cannot be made to publish.
func TestNoAnswerIsSentForAnOrderNoOwnerTokenVouchesFor(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node)
	link.work <- workItem{msg: orderMessage("x", r.order("junk", nil)), route: route{nostr: "aa", event: "bb"}}
	close(link.work)
	link.workLoop()
	if len(link.out.pending) != 0 || len(link.in.inFlight) != 0 {
		t.Fatalf("pending %d, in flight %v; want nothing", len(link.out.pending), link.in.inFlight)
	}
}

// movableClock is fixedClock whose time the test moves forward with pass, also while the node's goroutines read it:
// it starts at testNow, settled.
func movableClock() (clk *clock.Clock, pass func(time.Duration)) {
	var monotonic atomic.Int64
	monotonic.Store(int64(500 * time.Millisecond))
	clk = &clock.Clock{Local: func() time.Time { return time.Unix(testNow, 0) }, Monotonic: func() time.Duration { return time.Duration(monotonic.Load()) }}
	for _, source := range []string{"g1", "g2"} {
		clk.Observe(source, time.Unix(testNow, 0).UTC().Format(http.TimeFormat))
	}
	monotonic.Store(0)
	return clk, func(elapsed time.Duration) { monotonic.Add(int64(elapsed)) }
}

// runsNow reads how many orders ran while the node's goroutines may run more.
func (r *rig) runsNow() int {
	r.node.mu.Lock()
	defer r.node.mu.Unlock()
	return r.node.runs
}

// TestARewrappedOrderIsAnsweredRarelyAndNotAfterItsWindow (review finding 3): anyone who records an order event on a
// relay can wrap its content in new events of his own Nostr key, and each one is a repeat that the node answers from
// its store. The node runs the order once, publishes the answer to a repeat at most once per repeatAnswerEvery, and
// none once the order is older than its window plus the longest patience; the direct port still answers.
func TestARewrappedOrderIsAnsweredRarelyAndNotAfterItsWindow(t *testing.T) {
	relay := fakes.NewRelay()
	defer relay.Stop()
	r := newRig(t)
	clk, pass := movableClock()
	r.node.clock = clk
	r.node.cfg.Relays = []string{relay.URL()}
	link := newLink(r.node)
	link.start()
	if !waitUntil(10*time.Second, func() bool { return relay.Subscribers(nostr.OrderKind) == 1 }) {
		t.Fatal("the node never subscribed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	publisher, err := nostr.Dial(ctx, relay.URL(), nostr.Handlers{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()
	answers := func() int {
		count := 0
		relay.Set(func(relay *fakes.Relay) { count = relay.KindsIn[nostr.AnswerKind] })
		return count
	}
	sender, attacker := mustKey(t), mustKey(t)
	message := orderMessage(r.token(nil), r.order("legit", nil))
	original := r.orderEvent(t, sender, message)
	rewrapped := func(i int) nostr.Event {
		e := nostr.Event{CreatedAt: original.CreatedAt + int64(i), Kind: nostr.OrderKind, Tags: original.Tags, Content: original.Content}
		if err := e.Sign(attacker); err != nil {
			t.Fatal(err)
		}
		return e
	}
	if _, err := publisher.Publish(ctx, original); err != nil {
		t.Fatal(err)
	}
	if !waitUntil(5*time.Second, func() bool { return answers() == 1 }) {
		t.Fatalf("the order was not answered: %d answer events", answers())
	}
	for i := 1; i <= 20; i++ {
		if _, err := publisher.Publish(ctx, rewrapped(i)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	if r.runsNow() != 1 || answers() != 2 {
		t.Fatalf("20 rewrapped copies in 2 s: runs %d, %d answer events published; want 1 run, the answer and one repeat", r.runsNow(), answers())
	}
	pass((maxOrderAgeS + execMaxTimeoutS + 30 + 1) * time.Second)
	time.Sleep(repeatAnswerEvery)
	if _, err := publisher.Publish(ctx, rewrapped(21)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if answers() != 2 {
		t.Fatalf("a repeat of an order issued %v ago was answered", repeatAnswerFor)
	}
	if answer := r.handle(message); answer.Output != "hi" || r.runsNow() != 1 {
		t.Fatalf("the direct port: %+v, runs %d", answer, r.runsNow())
	}
}

// TestAFloodThroughOneRelayDoesNotDelayAnOrderThroughAnother (review of the relays' read loops): of the node's two
// relays, one forwards a flood of events as large as a relay frame; an order through the other must not wait behind
// it. Each copy costs the node a full signature check before its id is known as seen (E3), so a queue that the relays
// shared in front of the checks would hold the order back by one check per copy queued before it.
func TestAFloodThroughOneRelayDoesNotDelayAnOrderThroughAnother(t *testing.T) {
	flood, other := fakes.NewRelay(), fakes.NewRelay()
	defer flood.Stop()
	defer other.Stop()
	r := newRig(t)
	r.node.clock, _ = movableClock()
	r.node.cfg.Relays = []string{flood.URL(), other.URL()}
	link := newLink(r.node)
	link.start()
	if !waitUntil(10*time.Second, func() bool { return flood.Subscribers(nostr.OrderKind) == 1 && other.Subscribers(nostr.OrderKind) == 1 }) {
		t.Fatal("the node did not subscribe on both relays")
	}
	heavy := nostr.Event{CreatedAt: int64(testNow), Kind: nostr.OrderKind, Tags: [][]string{{"p", nostr.PubKeyHex(r.node.transport.Nostr)}},
		Content: strings.Repeat("A", 1_000_000)}
	if err := heavy.Sign(mustKey(t)); err != nil {
		t.Fatal(err)
	}
	var checks []time.Duration
	for range 3 {
		started := time.Now()
		_ = heavy.Verify()
		checks = append(checks, time.Since(started))
	}
	slices.Sort(checks)
	check := checks[1]
	dial := func(relay *fakes.Relay) *nostr.Conn {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := nostr.Dial(ctx, relay.URL(), nostr.Handlers{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	flooding, stop := sync.WaitGroup{}, make(chan struct{})
	defer func() { close(stop); flooding.Wait() }()
	for range 3 { // three publishers: the relay forwards copies faster than the node can check them
		publisher := dial(flood)
		flooding.Go(func() {
			defer publisher.Close()
			for {
				select {
				case <-stop:
					return
				default:
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					_, _ = publisher.Publish(ctx, heavy)
					cancel()
				}
			}
		})
	}
	// Without -race the node reads a copy in half the time it checks one, so a shared queue would hold over 100
	// copies after 250 checks' time; the cap keeps a -race run short, where reading is the slower step.
	time.Sleep(min(250*check, 1500*time.Millisecond))
	orders := dial(other)
	defer orders.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	started := time.Now()
	if _, err := orders.Publish(ctx, r.orderEvent(t, mustKey(t), orderMessage(r.token(nil), r.order("through another relay", nil)))); err != nil {
		t.Fatal(err)
	}
	limit := 100 * check
	if !waitUntil(limit, func() bool { return r.runsNow() == 1 }) {
		waitUntil(30*time.Second, func() bool { return r.runsNow() == 1 })
		t.Fatalf("the order through the other relay ran %v after it was published (runs %d), not within %v, the time of 100 checks of the flood (%v each)",
			time.Since(started), r.runsNow(), limit, check)
	}
	t.Logf("ran %v after it was published: %.0f checks of the flood (%v each)", time.Since(started), float64(time.Since(started))/float64(check), check)
}

func mustKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	key, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func waitUntil(limit time.Duration, condition func() bool) bool {
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if condition() {
			return true
		}
	}
	return false
}

// TestARelayCannotFloodTheLogWithNotices: a relay's NOTICE is logged at once the first time, then at most once a
// minute, cut to noticeLogChars, with the count of those left out.
func TestARelayCannotFloodTheLogWithNotices(t *testing.T) {
	capture := captureLog(t)
	at := time.Unix(1_800_000_000, 0)
	notices := &noticeLog{now: func() time.Time { return at }}
	notices.notice("wss://r1", strings.Repeat("x", 1<<20))
	for range 1000 {
		notices.notice("wss://r1", "again")
	}
	notices.notice("wss://r2", "other relay")
	at = at.Add(noticeEvery)
	notices.notice("wss://r1", "a minute later")
	logged := capture.text()
	if lines := strings.Count(logged, "NOTICE"); lines != 3 {
		t.Fatalf("%d lines logged, want 3 (r1 twice, r2 once):\n%.600s", lines, logged)
	}
	if len(logged) > 1000 {
		t.Fatalf("%d bytes logged for a notice of 1 MiB", len(logged))
	}
	if !strings.Contains(logged, "(1000 more within") {
		t.Fatalf("the left-out count is missing:\n%.600s", logged)
	}
}
