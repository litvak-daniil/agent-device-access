package node

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

func TestAnAlteredCopyDoesNotTakeTheIDOfTheRealEvent(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node)
	sender, _ := btcec.NewPrivateKey()
	real := r.orderEvent(t, sender, orderMessage(r.token(nil), r.order("real", nil)))
	altered := real
	altered.Content = "A" + real.Content[1:]
	forged := r.orderEvent(t, sender, orderMessage(r.token(nil), r.order("forged", nil)))
	forged.Tags = [][]string{{"p", strings.Repeat("0", 64)}}
	link.in.deliver("wss://a", altered)
	link.in.deliver("wss://a", forged)
	link.in.deliver("wss://a", real)
	link.in.deliver("wss://b", real)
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

func TestJunkEnvelopesDoNotCrowdOutAnOrderWhileTheWorkLoopIsBusy(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node) // the work loop is not started: an order running there takes nothing from the queue either
	stranger := newParty(t)
	forged := r.sign(stranger.priv, map[string]any{"v": 3, "typ": "token", "sub": "x", "sender_key": wire.B64(r.sender.pub),
		"hosts": r.hosts("box"), "kinds": []string{"echo"}, "exp": testNow + 60, "jti": testID("forged")})
	for i := range ordersQueued + 8 {
		junk := orderMessage("x", "y") // anyone who reads the device record can seal this to the node
		if i%2 == 1 {
			junk = orderMessage(forged, r.order(fmt.Sprintf("junk %d", i), nil))
		}
		link.in.deliver("wss://a", r.orderEvent(t, mustKey(t), junk))
	}
	legit := r.orderEvent(t, mustKey(t), orderMessage(r.token(nil), r.order("legit", nil)))
	link.in.deliver("wss://b", legit)
	if len(link.work) != 1 {
		t.Fatalf("%d orders queued, want only the one under the owner's token", len(link.work))
	}
	if item := <-link.work; item.route.event != legit.ID {
		t.Fatalf("queued %+v, want the owner's order", item.route)
	}
}

func TestPassesOfAnotherDeviceDoNotCrowdOutAnOrderWhileTheWorkLoopIsBusy(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node) // the work loop is not started: an order running there takes nothing from the queue either
	other := newParty(t)
	otherPass := r.sign(r.owner.priv, map[string]any{"v": 3, "typ": "token", "sub": "mallory", "sender_key": wire.B64(r.sender.pub),
		"hosts": []map[string]string{{"name": "other", "key": wire.B64(other.pub)}}, "kinds": []string{"echo"}, "exp": testNow - 86400, "jti": testID("other")})
	for i := range ordersQueued + 8 { // a pass of another device the owner once signed, even an expired one
		link.in.deliver("wss://a", r.orderEvent(t, mustKey(t), orderMessage(otherPass, r.order(fmt.Sprint("other ", i), nil))))
	}
	legit := r.orderEvent(t, mustKey(t), orderMessage(r.token(nil), r.order("legit", nil)))
	link.in.deliver("wss://b", legit)
	queued, found := len(link.work), false
	for len(link.work) > 0 {
		found = found || (<-link.work).route.event == legit.ID
	}
	if !found || queued > ordersQueued/2+1 {
		t.Fatalf("%d orders queued, the owner's among them: %v; want at most %d under the other device's pass and the owner's", queued, found, ordersQueued/2)
	}
}

// drainQueue empties the queue and says how many orders waited and whether the event wanted was among them.
func drainQueue(link *Link, wanted string) (queued int, found bool) {
	queued = len(link.work)
	for len(link.work) > 0 {
		found = found || (<-link.work).route.event == wanted
	}
	return queued, found
}

func TestOrdersTheSenderDidNotSignDoNotCrowdOutAnOrderWhileTheWorkLoopIsBusy(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node) // the work loop is not started: an order running there takes nothing from the queue either
	stranger := newParty(t)
	pass := r.token(nil) // a pass is no secret: it stays with every former member, in logs and in commits
	for i := range ordersQueued + 8 {
		junk := r.sign(stranger.priv, map[string]any{"v": 3, "typ": "order", "order_id": testID(fmt.Sprint("junk ", i)), "host": "box",
			"kind": "echo", "args": map[string]any{"text": "x"}, "issued_at": testNow, "reply_x25519": wire.B64(r.reply.PublicKey().Bytes())})
		link.in.deliver("wss://a", r.orderEvent(t, mustKey(t), orderMessage(pass, junk)))
	}
	legit := r.orderEvent(t, mustKey(t), orderMessage(pass, r.order("legit", nil)))
	link.in.deliver("wss://b", legit)
	if queued, found := drainQueue(link, legit.ID); queued != 1 || !found {
		t.Fatalf("%d orders queued, the owner's among them: %v; want only the one its sender signed", queued, found)
	}
}

func TestPassesThatAreExpiredOrRevokedDoNotCrowdOutAnOrderWhileTheWorkLoopIsBusy(t *testing.T) {
	r := newRig(t)
	if taken, err := r.node.revocations.Offer(r.ownerRecord(10, 5, testID("revoked"))); !taken || err != nil {
		t.Fatalf("the owner record was not taken: %v", err)
	}
	// A former member's passes for this device, with orders his own key signed: only the full checks refuse them.
	for name, pass := range map[string]string{
		"expired": r.token(map[string]any{"exp": testNow - 60, "jti": testID("expired")}),
		"revoked": r.token(map[string]any{"jti": testID("revoked")}),
	} {
		link := newLink(r.node) // the work loop is not started: an order running there takes nothing from the queue either
		for i := range ordersQueued + 8 {
			link.in.deliver("wss://a", r.orderEvent(t, mustKey(t), orderMessage(pass, r.order(fmt.Sprint(name, " ", i), nil))))
		}
		legit := r.orderEvent(t, mustKey(t), orderMessage(r.token(nil), r.order("legit "+name, nil)))
		link.in.deliver("wss://b", legit)
		if queued, found := drainQueue(link, legit.ID); !found || queued > ordersQueued/2+1 {
			t.Errorf("%s: %d orders queued, the owner's among them: %v; want at most %d under the %s pass and the owner's", name, queued, found, ordersQueued/2, name)
		}
	}
}

func TestRecordedOrdersOutsideTheirWindowDoNotCrowdOutAnOrderWhileTheWorkLoopIsBusy(t *testing.T) {
	r := newRig(t)
	pass := r.token(nil) // still valid: a stranger rewraps the orders its sender sent, recorded from a public relay
	for name, issuedAt := range map[string]float64{"old": testNow - maxOrderAgeS - 1, "ahead": testNow + maxOrderFutureS + 1} {
		link := newLink(r.node) // the work loop is not started: an order running there takes nothing from the queue either
		for i := range ordersQueued + 8 {
			recorded := r.order(fmt.Sprint(name, " ", i), map[string]any{"issued_at": issuedAt})
			link.in.deliver("wss://a", r.orderEvent(t, mustKey(t), orderMessage(pass, recorded)))
		}
		legit := r.orderEvent(t, mustKey(t), orderMessage(pass, r.order("legit "+name, nil)))
		link.in.deliver("wss://b", legit)
		if queued, found := drainQueue(link, legit.ID); !found || queued > ordersQueued/2+1 {
			t.Errorf("%s: %d orders queued, the owner's among them: %v; want at most %d outside the window and the owner's", name, queued, found, ordersQueued/2)
		}
	}
}

func TestExpiryAndTheOrderWindowAreNotJudgedBeforeTheQueueUntilTheClockSettles(t *testing.T) {
	r := newRig(t)
	dayAhead := time.Unix(testNow, 0).Add(24 * time.Hour) // no source has agreed yet: the local clock may be far off
	r.node.clock = &clock.Clock{Local: func() time.Time { return dayAhead }, Monotonic: func() time.Duration { return 0 }}
	link := newLink(r.node)
	pass := r.token(nil) // valid at the true time, expired by the local clock, as the orders are a day old by it
	for i := range ordersQueued {
		link.in.deliver("wss://a", r.orderEvent(t, mustKey(t), orderMessage(pass, r.order(fmt.Sprint("valid ", i), nil))))
	}
	if queued, _ := drainQueue(link, ""); queued != ordersQueued {
		t.Fatalf("%d orders queued under a valid pass before the clock settled, want %d", queued, ordersQueued)
	}
}

func TestRefusalsThatAreNotStoredArePublishedWithinABudget(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node)
	done := make(chan struct{})
	started := time.Now()
	go func() { link.workLoop(); close(done) }()
	expired := r.token(map[string]any{"exp": testNow - 60})
	for i := range 200 { // copies of recorded order events need no secret
		message := orderMessage(expired, r.order(fmt.Sprint("expired ", i), nil))
		if i%2 == 1 { // issued two hours ago: its answer may have been dropped
			message = orderMessage(r.token(nil), r.order(fmt.Sprint("stale ", i), map[string]any{"issued_at": testNow - 7200}))
		}
		link.work <- workItem{msg: message, route: route{nostr: "aa", event: fmt.Sprint(i)}}
	}
	link.work <- workItem{msg: orderMessage(r.token(nil), r.order("accepted", nil)), route: route{nostr: "aa", event: "accepted"}}
	close(link.work)
	<-done
	budget := refusalBurst + int(time.Since(started)/refusalEvery) // each kind has its own
	if head := link.out.pending[len(link.out.pending)-1]; len(link.out.pending) > 2*budget+1 || head.orderID != testID("accepted") {
		t.Fatalf("%d answers to publish for 200 refusals and an accepted order; want at most %d of each kind and the accepted answer", len(link.out.pending), budget)
	}
}

func TestStaleCopiesDoNotStarveTheRefusalOfAnExpiredPass(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node)
	done := make(chan struct{})
	go func() { link.workLoop(); close(done) }()
	expired := orderMessage(r.token(map[string]any{"exp": testNow - 60}), r.order("expired", nil))
	for i := range 30 { // a stranger's rewrapped copies of recorded orders issued two hours ago, 10 a second
		stale := orderMessage(r.token(nil), r.order(fmt.Sprint("stale ", i), map[string]any{"issued_at": testNow - 7200}))
		link.work <- workItem{msg: stale, route: route{nostr: "aa", event: fmt.Sprint(i)}}
		if i == 25 { // a sender whose pass expired: the contract answers it "token expired"
			link.work <- workItem{msg: expired, route: route{nostr: "bb", event: "expired"}}
		}
		time.Sleep(100 * time.Millisecond)
	}
	close(link.work)
	<-done
	answered := false
	for _, pending := range link.out.pending {
		answered = answered || pending.orderID == testID("expired")
	}
	if !answered {
		t.Fatalf("%d answers to publish, none to the sender whose pass expired", len(link.out.pending))
	}
}

func TestTheRefusalBudgetGainsOnePerInterval(t *testing.T) {
	var budget refusalBudget
	start := time.Unix(1_800_000_000, 0)
	takes := func(at time.Duration, count int) int {
		taken := 0
		for range count {
			if budget.take(start.Add(at)) {
				taken++
			}
		}
		return taken
	}
	for _, step := range []struct {
		at          time.Duration
		tries, want int
	}{
		{0, 10, refusalBurst},
		{refusalEvery - time.Millisecond, 1, 0},
		{refusalEvery, 2, 1},
		{2*refusalEvery + refusalEvery/2, 2, 1},
		{time.Hour, 10, refusalBurst},
	} {
		if got := takes(step.at, step.tries); got != step.want {
			t.Fatalf("at %v: %d of %d taken, want %d", step.at, got, step.tries, step.want)
		}
	}
}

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

func (r *rig) runsNow() int {
	r.node.mu.Lock()
	defer r.node.mu.Unlock()
	return r.node.runs
}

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
	// Once its answer is dropped, a copy is no repeat: it is refused again, not stored, and E24's limit does not hold it.
	if err := r.node.pruneAnswers(); err != nil || len(r.heldAnswers()) != 0 {
		t.Fatalf("prune: %v, %d answers held", err, len(r.heldAnswers()))
	}
	for i := 22; i < 42; i++ {
		if _, err := publisher.Publish(ctx, rewrapped(i)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(time.Second)
	if published := answers() - 2; published > refusalBurst || r.runsNow() != 1 {
		t.Fatalf("20 rewrapped copies in 2 s after the answer was dropped: %d answer events published, runs %d; want at most %d", published, r.runsNow(), refusalBurst)
	}
}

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
	for range 3 {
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
	// Without -race a shared queue would hold over 100 copies after 250 checks; the cap keeps a -race run short.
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
