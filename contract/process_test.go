package contract

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/envelope"
	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/nostr"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// The node as a process next to the fakes (declared after the review of 2026-11-20, moved from the Python suite):
//
//	P-busy   the direct port is held by another program: the channel still works; the port is served once free.
//	P-outage no relay answers for 6 s: one "down" line per relay, not one per retry, then one "up again".
//	P-flood  150 order events without a valid token: nothing on disk, no answer event published, a real order after
//	         them answered within 15 s.
//	P-disk   an answer that cannot be written stops the node; started again, the order is "interrupted", ran once.
//	H2       kill -9 (TerminateProcess on Windows) while idle: the same order message gets its first answer, one
//	         journal entry.
//	H3       kill -9 during a 5 s order: the sender's next copy gets "interrupted"; one journal entry, interrupted.
func processStand(t *testing.T) (*stand, *nodeProcess, *sender) {
	s := newStand(t)
	snd := newSender(t, s)
	node := newNode(t, s, snd.ownerKey(), "echo,sleep,info,exec")
	snd.node = node
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("node log:\n" + node.log())
		}
	})
	return s, node, snd
}

func TestATakenDirectPortDoesNotStopTheChannel(t *testing.T) {
	s, node, snd := processStand(t)
	squatter, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", node.port))
	if err != nil {
		t.Fatal(err)
	}
	node.start()
	if !waitFor(10*time.Second, func() bool { return len(s.gateways[0].Held()) == 1 }) {
		t.Fatal("no device record on the board")
	}
	key, _ := pkarr.ZDecodeKey(s.gateways[0].Held()[0])
	node.nodeKey = wire.B64(key)
	if got := snd.send(snd.message(snd.token(tokenOptions{}), "echo", nil), 15*time.Second); output(got) != "hello" {
		t.Fatalf("with the port taken: %v", got.err)
	}
	squatter.Close()
	if !waitFor(8*time.Second, func() bool { return node.call("GET", "/health", nil, nil) == 200 }) {
		t.Fatal("the direct port was not served once free")
	}
	down := fmt.Sprintf("direct port 127.0.0.1:%d: down", node.port)
	if strings.Count(node.log(), down) != 1 || !strings.Contains(node.log(), fmt.Sprintf("direct port 127.0.0.1:%d: up again after", node.port)) {
		t.Fatal("the port's outage is not logged once down and once up")
	}
}

func TestAnOutageIsLoggedWhenItStartsAndWhenItEnds(t *testing.T) {
	s, node, _ := processStand(t)
	for _, relay := range s.relays {
		relay.Stop()
	}
	node.start()
	time.Sleep(6 * time.Second)
	during := node.log()
	for _, relay := range s.relays {
		relay.Start()
	}
	for _, relay := range s.relays {
		back := "channel " + relay.URL() + ": up again after"
		if !waitFor(10*time.Second, func() bool { return strings.Contains(node.log(), back) }) {
			t.Fatalf("%s never logged up again", relay.URL())
		}
		if strings.Count(during, "channel "+relay.URL()+": down") != 1 || strings.Count(during, relay.URL()) != 2 {
			t.Fatalf("%s: not one down line during the outage:\n%s", relay.URL(), during) // the start line names it too
		}
	}
}

func TestAFloodOfUnsignedOrdersLeavesNothingOnDiskAndGetsNoAnswer(t *testing.T) {
	s, node, snd := processStand(t)
	node.start()
	if !node.up() {
		t.Fatal("the node never subscribed")
	}
	record, _ := snd.record()
	conn, err := nostr.Dial(context.Background(), s.relays[0].URL(), nostr.Handlers{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 150 {
		plaintext, _ := json.Marshal(snd.message("x", "echo", nil))
		sealed, _ := envelope.Seal(record.X25519, plaintext)
		e := nostr.Event{CreatedAt: time.Now().Unix(), Kind: nostr.OrderKind, Tags: [][]string{{"p", record.Nostr}}, Content: base64.StdEncoding.EncodeToString(sealed)}
		_ = e.Sign(snd.transport.Nostr)
		_, _ = conn.Publish(context.Background(), e)
	}
	conn.Close()
	started := time.Now()
	got := snd.send(snd.message(snd.token(tokenOptions{}), "echo", map[string]any{"text": "behind the flood"}), 30*time.Second)
	answers := 0
	for _, relay := range s.relays {
		relay.Set(func(r *fakes.Relay) { answers += r.KindsIn[nostr.AnswerKind] })
	}
	if output(got) != "behind the flood" || time.Since(started) > 15*time.Second {
		t.Fatalf("the real order: %v after %v", got.err, time.Since(started))
	}
	if node.lines("answers.jsonl") != 1 || node.lines("journal.jsonl") != 1 || !strings.Contains(node.log(), "bad token signature; not stored") {
		t.Fatalf("on disk: %d answers, %d journal lines", node.lines("answers.jsonl"), node.lines("journal.jsonl"))
	}
	if answers != len(s.relays) {
		t.Fatalf("%d answer events published for one real order", answers)
	}
}

func TestAFailedAnswerWriteStopsTheNodeAndTheOrderNeverRunsTwice(t *testing.T) {
	_, node, snd := processStand(t)
	node.start()
	if !node.up() {
		t.Fatal("the node never subscribed")
	}
	token := snd.token(tokenOptions{})
	snd.direct(snd.message(token, "echo", nil))
	marker := filepath.Join(node.dir, "ran")
	// A directory where answers.jsonl was: no append can open it, also as root (chmod would not stop root).
	answers := filepath.Join(node.dir, "state", "answers.jsonl")
	kept, err := os.ReadFile(answers)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(answers); err != nil || os.Mkdir(answers, 0o700) != nil {
		t.Fatal("cannot put a directory where answers.jsonl was")
	}
	order := snd.message(token, "exec", map[string]any{"cmd": appendLine("ran", marker)})
	node.call("POST", "/orders", order, nil) // the node exits while the answer is due
	if !waitFor(5*time.Second, node.exited) || !strings.Contains(node.log(), "cannot write the answer to disk") {
		t.Fatal("the node served on after it could not write an answer")
	}
	if err := os.Remove(answers); err != nil || os.WriteFile(answers, kept, 0o600) != nil {
		t.Fatal("cannot put answers.jsonl back")
	}
	node.start()
	node.up()
	answer := snd.direct(order)
	ran, _ := os.ReadFile(marker)
	if answer.Decision != "interrupted" || answer.Reason != "node restarted while running" || string(ran) != "ran"+lineEnd {
		t.Fatalf("answer %+v, ran %q", answer, ran)
	}
}

func TestKillWhileIdleThenTheSameOrderGetsItsFirstAnswer(t *testing.T) {
	_, node, snd := processStand(t)
	node.start()
	node.up()
	sideEffect := filepath.Join(node.dir, "side-effect")
	message := snd.message(snd.token(tokenOptions{}), "exec", map[string]any{"cmd": appendLineThenRandom("once", sideEffect)})
	first := snd.send(message, 15*time.Second)
	node.kill()
	node.start()
	node.up()
	again := snd.send(message, 15*time.Second)
	ran, _ := os.ReadFile(sideEffect)
	if first.blob == "" || again.blob != first.blob || snd.runsOf(message) != 1 || string(ran) != "once"+lineEnd ||
		!strings.Contains(node.log(), `order "`+orderID(message)+`": a repeat`) {
		t.Fatalf("first %v, again %v, runs %d, side effect %q", first.err, again.err, snd.runsOf(message), ran)
	}
}

func TestKillDuringAnOrderGivesInterruptedAndItNeverRunsToItsEnd(t *testing.T) {
	_, node, snd := processStand(t)
	node.start()
	node.up()
	slow := snd.message(snd.token(tokenOptions{}), "sleep", map[string]any{"seconds": 5})
	var got outcome
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); got = snd.send(slow, 40*time.Second) }()
	time.Sleep(1500 * time.Millisecond)
	node.kill()
	node.start()
	wg.Wait()
	var decisions []any
	for _, entry := range node.journal() {
		if entry["order_id"] == orderID(slow) {
			decisions = append(decisions, entry["decision"])
		}
	}
	if got.answer == nil || got.answer.Decision != "interrupted" || got.answer.Reason != "node restarted while running" || len(decisions) != 1 || decisions[0] != "interrupted" {
		t.Fatalf("answer %v (%v), journal %v", got.answer, got.err, decisions)
	}
}
