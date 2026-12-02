package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// answerRecordV0100 is a line of answers.jsonl as v0.10.0 (5b463d4) writes and reads it: without issued_at.
type answerRecordV0100 struct {
	OrderID   string `json:"order_id"`
	Answer    string `json:"answer"`
	Reply     string `json:"reply_x25519"`
	OrderHash string `json:"order_sha256"`
}

func (r *rig) read(name string) []byte {
	r.t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil {
		r.t.Fatal(err)
	}
	return raw
}

func (r *rig) write(name string, lines []any) {
	r.t.Helper()
	var text bytes.Buffer
	for _, line := range lines {
		raw, err := json.Marshal(line)
		if err != nil {
			r.t.Fatal(err)
		}
		text.Write(append(raw, '\n'))
	}
	if err := os.WriteFile(filepath.Join(r.dir, name), text.Bytes(), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// restartWith is restart with another clock: the answers it loads are kept since that clock's steady time.
func (r *rig) restartWith(clk *clock.Clock) {
	r.t.Helper()
	store, err := openStore(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	cfg := Config{Name: "box", OwnerKey: r.owner.pub, AllowedKinds: map[string]bool{"echo": true, "sleep": true, "info": true, "exec": true}}
	if r.node, err = newNode(cfg, r.nodeKey.priv, store, clk); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) heldAnswers() map[string]storedAnswer {
	r.node.mu.Lock()
	defer r.node.mu.Unlock()
	return r.node.handled
}

func issuedAt(seconds float64) *float64 { return &seconds }

func TestOnlyTheAnswersOfTheWindowAreKeptAndTheFileIsCompacted(t *testing.T) {
	r := newRig(t)
	ran := orderMessage(r.token(nil), r.order("ran", nil))
	legacyRan := orderMessage(r.token(nil), r.order("legacy ran", nil))
	// Refused now; under a pass still valid when its issued_at comes, it would run then if it were forgotten.
	legacyRefused := orderMessage(r.token(map[string]any{"exp": testNow + 7200}), r.order("legacy refused", map[string]any{"issued_at": testNow + 3600}))
	for _, message := range []wire.OrderMessage{ran, legacyRan, legacyRefused} {
		r.handle(message)
	}
	// v0.10.0 wrote the two legacy lines; 300 answers of 64 KiB, issued two hours ago, make the file large.
	var lines []any
	for _, line := range bytes.Split(bytes.TrimSpace(r.read(answersFile)), []byte("\n")) {
		var record answerRecord
		if err := json.Unmarshal(line, &record); err != nil || record.IssuedAt == nil || *record.IssuedAt == 0 {
			t.Fatalf("a line without issued_at: %s (%v)", line, err)
		}
		lines = append(lines, record)
		if record.OrderID != testID("ran") {
			lines[len(lines)-1] = answerRecordV0100{OrderID: record.OrderID, Answer: record.Answer, Reply: record.Reply, OrderHash: record.OrderHash}
		}
	}
	for i := range 300 {
		lines = append(lines, answerRecord{OrderID: testID(fmt.Sprint("bulk ", i)), Answer: strings.Repeat("A", 64<<10), Reply: "r", OrderHash: "h", IssuedAt: issuedAt(testNow - 7200)})
	}
	r.write(answersFile, lines)
	large := len(r.read(answersFile))
	clk, pass := movableClock()
	r.restartWith(clk)
	if err := r.node.pruneAnswers(); err != nil || len(r.heldAnswers()) != 303 {
		t.Fatalf("%d answers held right after the start (%v), want all 303: none was kept %v yet", len(r.heldAnswers()), err, repeatAnswerFor)
	}

	pass(repeatAnswerFor + time.Second)
	now := testNow + repeatAnswerFor.Seconds() + 1
	recent := orderMessage(r.token(nil), r.order("recent", map[string]any{"issued_at": now}))
	r.handle(recent)
	if err := r.node.pruneAnswers(); err != nil {
		t.Fatal(err)
	}
	held := r.heldAnswers()
	_, recentHeld := held[testID("recent")]
	_, refusalHeld := held[testID("legacy refused")]
	compacted := r.read(answersFile)
	if len(held) != 2 || !recentHeld || !refusalHeld || len(compacted) > 16<<10 {
		t.Fatalf("%d answers held, answers.jsonl %d bytes (was %d); want the recent one and the refusal of v0.10.0", len(held), len(compacted), large)
	}
	t.Logf("answers.jsonl: %d bytes before the prune, %d after", large, len(compacted))
	for _, line := range bytes.Split(bytes.TrimSpace(compacted), []byte("\n")) {
		var old answerRecordV0100 // a rollback to v0.10.0 reads the compacted file
		var record answerRecord
		if json.Unmarshal(line, &old) != nil || json.Unmarshal(line, &record) != nil || held[old.OrderID].answer != old.Answer {
			t.Fatalf("a line v0.10.0 cannot read: %s", line)
		}
		if legacy := record.OrderID == testID("legacy refused"); legacy != (record.IssuedAt == nil) || (!legacy && *record.IssuedAt != now) {
			t.Fatalf("%s: issued_at %v", record.OrderID, record.IssuedAt)
		}
	}

	journal := r.read(journalFile)
	if answer := r.handle(ran); answer.Reason != "order too old" || r.runsNow() != 1 {
		t.Fatalf("a copy of the order whose answer was dropped got %+v, runs %d", answer, r.runsNow())
	}
	if !bytes.Equal(r.read(answersFile), compacted) || !bytes.Equal(r.read(journalFile), journal) {
		t.Fatal("the refusal of a copy older than the window was written")
	}
	if answer := r.handle(recent); answer.Output != "hi" || r.runsNow() != 1 {
		t.Fatalf("a copy of the recent order got %+v, runs %d", answer, r.runsNow())
	}

	pass(3600*time.Second - repeatAnswerFor - time.Second) // the refused order's issued_at comes
	if err := r.node.pruneAnswers(); err != nil {
		t.Fatal(err)
	}
	if held := r.heldAnswers(); len(held) != 1 {
		t.Fatalf("%d answers held an hour later, want only the refusal of v0.10.0", len(held))
	}
	if answer := r.handle(legacyRefused); answer.Reason != "order from the future" || r.runsNow() != 1 {
		t.Fatalf("the order refused by v0.10.0 got %+v, runs %d, when its issued_at came", answer, r.runsNow())
	}
}

func TestARefusalOfAnOrderDatedAheadIsKeptUntilItOrItsPassComes(t *testing.T) {
	r := newRig(t)
	clk, pass := movableClock()
	r.node.clock = clk
	token := r.token(map[string]any{"exp": testNow + 3600})
	soon := orderMessage(token, r.order("soon", map[string]any{"issued_at": testNow + 2000}))
	farAhead := orderMessage(token, r.order("far ahead", map[string]any{"issued_at": 1e12}))
	for _, message := range []wire.OrderMessage{soon, farAhead} {
		if answer := r.handle(message); answer.Reason != "order from the future" {
			t.Fatalf("answer %+v", answer)
		}
	}
	pass(2000 * time.Second) // the first one's issued_at comes: its refusal still holds
	if err := r.node.pruneAnswers(); err != nil || len(r.heldAnswers()) != 2 {
		t.Fatalf("%d answers held when the first order's issued_at came (%v)", len(r.heldAnswers()), err)
	}
	if answer := r.handle(soon); answer.Reason != "order from the future" || r.runsNow() != 0 {
		t.Fatalf("a copy got %+v, runs %d", answer, r.runsNow())
	}
	pass(1600*time.Second + repeatAnswerFor + time.Second) // the pass expired more than repeatAnswerFor ago
	if err := r.node.pruneAnswers(); err != nil || len(r.heldAnswers()) != 0 {
		t.Fatalf("%d answers held after the pass expired; a refusal of an order dated year 33658 would stay for ever (%v)", len(r.heldAnswers()), err)
	}
	if answer := r.handle(farAhead); answer.Decision != "refused" || r.runsNow() != 0 {
		t.Fatalf("a copy after the pass expired got %+v, runs %d", answer, r.runsNow())
	}
}

func TestAnAnswerIsKeptItsWindowOfSteadyTimeWhateverTheSources(t *testing.T) {
	r := newRig(t)
	var monotonic atomic.Int64
	local := time.Unix(testNow, 0)
	clk := &clock.Clock{Local: func() time.Time { return local }, Monotonic: func() time.Duration { return time.Duration(monotonic.Load()) }}
	observe := func(date time.Time) {
		for _, source := range []string{"g1", "g2"} {
			clk.Observe(source, date.UTC().Format(http.TimeFormat))
		}
	}
	observe(time.Unix(testNow, 0))
	r.node.clock = clk
	message := orderMessage(r.token(nil), r.order("ran", nil))
	r.handle(message)
	observe(time.Unix(testNow, 0).Add(2 * time.Hour)) // most sources jump two hours ahead
	if err := r.node.pruneAnswers(); err != nil || len(r.heldAnswers()) != 1 {
		t.Fatalf("%d answers held after the sources jumped ahead (%v)", len(r.heldAnswers()), err)
	}
	observe(time.Unix(testNow, 0)) // and back, while a copy of the order is still inside its window
	if answer := r.handle(message); answer.Output != "hi" || r.runsNow() != 1 {
		t.Fatalf("the copy got %+v, runs %d; want the first answer", answer, r.runsNow())
	}
}

func TestAnswersAreNotPrunedBeforeTheClockSettles(t *testing.T) {
	r := newRig(t)
	r.handle(orderMessage(r.token(nil), r.order("early", map[string]any{"issued_at": testNow + 3600}))) // refused, kept until then
	if err := r.node.store.appendLine(answersFile, answerRecord{OrderID: testID("old"), Answer: "P.sig", IssuedAt: issuedAt(testNow - 7200)}); err != nil {
		t.Fatal(err)
	}
	var monotonic atomic.Int64
	dayAhead := time.Unix(testNow, 0).Add(24 * time.Hour)
	clk := &clock.Clock{Local: func() time.Time { return dayAhead }, Monotonic: func() time.Duration { return time.Duration(monotonic.Load()) }}
	r.restartWith(clk)
	monotonic.Add(int64(repeatAnswerFor + time.Second))
	go r.node.pruneLoop()
	time.Sleep(200 * time.Millisecond)
	if held := len(r.heldAnswers()); held != 2 {
		t.Fatalf("%d answers held: pruned against a local clock a day ahead before the sources agreed", held)
	}
	for _, source := range []string{"g1", "g2"} {
		clk.Observe(source, time.Unix(testNow, 0).Add(repeatAnswerFor+time.Second).UTC().Format(http.TimeFormat))
	}
	if !waitUntil(5*time.Second, func() bool { return len(r.heldAnswers()) == 1 }) {
		t.Fatalf("%d answers held once the sources agreed, want the refusal of the order dated ahead", len(r.heldAnswers()))
	}
	if _, ok := r.heldAnswers()[testID("early")]; !ok {
		t.Fatal("the refusal of the order dated ahead was dropped")
	}
}

func TestARecordedOrderSentAgainAfterItsAnswerWasDroppedWritesNothing(t *testing.T) {
	r := newRig(t)
	clk, pass := movableClock()
	r.node.clock = clk
	message := orderMessage(r.token(map[string]any{"exp": testNow + 86400}), r.order("recorded", nil))
	r.handle(message)
	pass(repeatAnswerFor + time.Second)
	if err := r.node.pruneAnswers(); err != nil || len(r.heldAnswers()) != 0 {
		t.Fatalf("%d answers held (%v)", len(r.heldAnswers()), err)
	}
	answers, journal := r.read(answersFile), r.read(journalFile)
	link := newLink(r.node)
	for range 3 { // anyone subscribed to the node's key may have recorded the event and wrap it again
		link.work <- workItem{msg: message, route: route{nostr: "aa", event: "bb"}}
	}
	close(link.work)
	link.workLoop()
	if r.runsNow() != 1 || !bytes.Equal(r.read(answersFile), answers) || !bytes.Equal(r.read(journalFile), journal) {
		t.Fatalf("runs %d; the copies wrote to answers.jsonl or journal.jsonl", r.runsNow())
	}
}

func TestTheJournalHeldForGetJournalIsBounded(t *testing.T) {
	r := newRig(t)
	var lines []any
	for i := range 2*journalKept + 500 {
		lines = append(lines, JournalEntry{At: float64(i), OrderID: testID(fmt.Sprint(i)), Kind: "echo", Decision: "accepted", Path: "direct"})
	}
	r.write(journalFile, lines)
	r.restart()
	server := httptest.NewServer(directHandler(r.node, newLink(r.node)))
	defer server.Close()
	served := func() []JournalEntry {
		resp, err := http.Get(server.URL + "/journal")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var entries []JournalEntry
		if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	if entries := served(); len(entries) != journalKept || entries[0].At != journalKept+500 || entries[journalKept-1].At != 2*journalKept+499 {
		t.Fatalf("GET /journal: %d entries; want the newest %d", len(entries), journalKept)
	}
	r.handle(orderMessage(r.token(nil), r.order("newest", nil)))
	if entries := served(); len(entries) != journalKept || entries[0].At != journalKept+501 || entries[journalKept-1].OrderID != testID("newest") {
		t.Fatalf("GET /journal after an order: %d entries", len(entries))
	}
	if held := len(r.node.journal); held >= 2*journalKept {
		t.Fatalf("%d journal entries in memory", held)
	}
	if got := bytes.Count(r.read(journalFile), []byte("\n")); got != 2*journalKept+501 {
		t.Fatalf("journal.jsonl has %d lines, want every entry", got)
	}
}
