package contract

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/channel"
	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/nostr"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// TestContract runs the scenarios of CONTRACT.md v3 against one node, in order; each is a subtest that records its
// failure and lets the next one run. Declared before the first run of v3 (2026-11-20) and moved from the Python
// suite unchanged in substance:
//
//	M1  a relay holds the node's subscription within 20 s.          B1  both gateways serve the device record.
//	S1  a valid order runs; the answer carries the sender, exit_code null, one journal entry, path nostr.
//	S2 host not in token; S2b the token names this name with another device key; S2k kind not in token;
//	S4 token expired; S12 bad order signature (both answered, not journaled: refused before the order's signature
//	checked); S13 bad args.
//	I1 info has the ten fields; X1-X5 exec: exit code and output, no exec in the token, timeout, 64 KiB tail, 601 s.
//	C1  61,440 bytes of output arrive whole in at least two chunks through relays that refuse events over 64 KiB.
//	S9  an altering relay: answered through the honest one; both altering: no answer, nothing runs.
//	S10 a relay replays: runs once; the same message sent again gets the first answer, "a repeat" logged.
//	S11 a relay forges answers: the sender takes only the node's answer.
//	S14 a payload with "order_id" and "ORDER_ID" (newline): no answer, no journal entry, no forged log line.
//	S6  one relay stopped: orders through the other; back, the node subscribes again within 10 s.
//	S6b both relays stopped for 12 s while an order runs (past one resubmit that finds no relay): it runs once and is
//	    answered after they are back.
//	S15 a 12 s order the sender resubmits while it runs is answered once.
//	S3  a revocation on the board is refused within OWNER_RECORD_EVERY_S + 5 s; S3b an older owner record served by
//	    both gateways is never taken; S3c it survives a restart with both gateways emptied, and the node
//	    re-announces it.
//	S5  relays stopped, gateways down: an order to the direct port runs.
//	K1  all sources 2 h ahead: offset logged, orders at their time run, at local time "order too old".
//	K2  one gateway 2 h ahead: the clock does not move.  K3  no two sources agree: orders wait, then run.
func TestContract(t *testing.T) {
	s := newStand(t)
	for _, relay := range s.relays {
		relay.Set(func(r *fakes.Relay) { r.MaxEventBytes = 65536 })
	}
	snd := newSender(t, s)
	node := newNode(t, s, snd.ownerKey(), "echo,sleep,info,exec")
	snd.node = node
	node.start()
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("node log:\n" + node.log())
		}
	})
	if !node.up() {
		t.Fatalf("M1: the node never subscribed")
	}
	token := snd.token(tokenOptions{})

	t.Run("B1", func(t *testing.T) {
		key, _ := wire.PublicKey(node.nodeKey)
		name := pkarr.ZEncode(key)
		held := waitFor(10*time.Second, func() bool { return s.gateways[0].Payload(name) != nil && s.gateways[1].Payload(name) != nil })
		record, found := snd.record()
		check(t, "B1", held && found && strings.Join(record.Relays, ",") == strings.Join(s.relayURLs(), ",") && record.NodeVersion == "test" &&
			absDuration(time.Since(time.UnixMicro(int64(record.Timestamp)))) < 10*time.Second, record)
	})

	t.Run("S1", func(t *testing.T) {
		message := snd.message(token, "echo", nil)
		got := snd.send(message, 15*time.Second)
		a := got.answer
		var paths []any
		for _, entry := range node.journal() {
			if entry["order_id"] == orderID(message) {
				paths = append(paths, entry["path"])
			}
		}
		check(t, "S1", a != nil && a.Decision == "accepted" && a.Sender != nil && *a.Sender == "claude" && a.Output == "hello" && a.ExitCode == nil &&
			len(paths) == 1 && paths[0] == "nostr", got.err, paths)
	})

	t.Run("refusals", func(t *testing.T) {
		_, stranger, _ := ed25519.GenerateKey(rand.Reader)
		other := wire.B64(stranger.Public().(ed25519.PublicKey))
		cases := []struct {
			name, reason string
			message      wire.OrderMessage
			journaled    int
		}{
			{"S2", "host not in token", snd.message(snd.token(tokenOptions{hosts: []wire.HostEntry{{Name: "pi-2", Key: node.nodeKey}}}), "echo", nil), 1},
			{"S2b", "host not in token", snd.message(snd.token(tokenOptions{hosts: []wire.HostEntry{{Name: nodeName, Key: other}}}), "echo", nil), 1},
			{"S2k", "kind not in token", snd.message(snd.token(tokenOptions{kinds: []string{"echo"}}), "sleep", map[string]any{"seconds": 1}), 1},
			{"S4", "token expired", snd.message(snd.token(tokenOptions{ttl: -10 * time.Second}), "echo", nil), 0},
			{"S12", "bad order signature", snd.message(token, "echo", nil, orderOptions{signer: stranger}), 0},
			{"S13", "bad args", snd.message(token, "sleep", map[string]any{"seconds": "three"}), 1},
		}
		for _, c := range cases {
			got := snd.send(c.message, 15*time.Second)
			check(t, c.name, got.answer != nil && got.answer.Decision == "refused" && got.answer.Reason == c.reason && snd.runsOf(c.message) == c.journaled, reason(got), snd.runsOf(c.message))
		}
	})

	t.Run("kinds", func(t *testing.T) {
		got := snd.send(snd.message(token, "info", map[string]any{}), 15*time.Second)
		var facts map[string]any
		_ = json.Unmarshal([]byte(output(got)), &facts)
		host, _ := os.Hostname()
		check(t, "I1", len(facts) == 10 && facts["hostname"] == host && facts["os"] == runtime.GOOS && facts["node_version"] == "test", facts)

		shell := snd.message(token, "exec", map[string]any{"cmd": outErrExit3})
		got = snd.send(shell, 15*time.Second)
		check(t, "X1", got.answer != nil && got.answer.ExitCode != nil && *got.answer.ExitCode == 3 && got.answer.Output == outErrPrinted && snd.runsOf(shell) == 1, reason(got))

		marker := filepath.Join(t.TempDir(), "ran")
		got = snd.send(snd.message(snd.token(tokenOptions{kinds: []string{"info"}}), "exec", map[string]any{"cmd": "touch " + marker}), 15*time.Second)
		_, statErr := os.Stat(marker)
		check(t, "X2", reason(got) == "kind not in token" && os.IsNotExist(statErr), reason(got))

		started := time.Now()
		got = snd.send(snd.message(token, "exec", map[string]any{"cmd": startedThenSleep, "timeout_s": 1}), 15*time.Second)
		check(t, "X3", got.answer != nil && got.answer.Decision == "interrupted" && got.answer.Reason == "timed out" && time.Since(started) < 5*time.Second, reason(got))

		long := output(snd.send(snd.message(token, "exec", map[string]any{"cmd": longOutput}), 15*time.Second))
		header := fmt.Sprintf("[device-access: output cut to its last 65536 of %d bytes]\n", longOutputBytes)
		check(t, "X4", strings.HasPrefix(long, header) && strings.HasSuffix(long, longOutputEnd) && len(long) == len(header)+65536, len(long))

		check(t, "X5", reason(snd.send(snd.message(token, "exec", map[string]any{"cmd": succeed, "timeout_s": 601}), 15*time.Second)) == "bad args")
	})

	t.Run("C1", func(t *testing.T) {
		command, printed := sixtyKiBOf("b")
		got := snd.send(snd.message(token, "exec", map[string]any{"cmd": command}), 15*time.Second)
		id := ""
		if got.answer != nil {
			id = got.answer.OrderID
		}
		sent := lineWith(node.log(), `answer for "`+id+`" sent in `)
		check(t, "C1", output(got) == printed && len(got.blob) > nostr.ChunkBytes && sent != "" && !strings.Contains(sent, " sent in 1 events"), sent)
	})

	t.Run("hostile relays", func(t *testing.T) {
		first, second := s.relays[0], s.relays[1]
		first.Set(func(r *fakes.Relay) { r.Mode = fakes.Alter })
		throughOne := snd.message(token, "echo", map[string]any{"text": "one relay alters"})
		answered := output(snd.send(throughOne, 15*time.Second)) == "one relay alters"
		second.Set(func(r *fakes.Relay) { r.Mode = fakes.Alter })
		throughNone := snd.message(token, "echo", map[string]any{"text": "both alter"})
		lost := snd.send(throughNone, 6*time.Second)
		check(t, "S9", answered && snd.runsOf(throughOne) == 1 && lost.answer == nil && snd.runsOf(throughNone) == 0, lost.err)
		first.Set(func(r *fakes.Relay) { r.Mode = fakes.Replay })
		second.Set(func(r *fakes.Relay) { r.Mode = fakes.Honest })

		replayed := snd.message(token, "echo", map[string]any{"text": "replayed"})
		once := snd.send(replayed, 15*time.Second)
		first.ReplayLastOrder()
		time.Sleep(time.Second)
		again := snd.send(replayed, 15*time.Second)
		check(t, "S10", once.blob != "" && again.blob == once.blob && snd.runsOf(replayed) == 1 &&
			strings.Contains(node.log(), `order "`+orderID(replayed)+`": a repeat, the first answer is sent again`), reason(again))

		first.Set(func(r *fakes.Relay) { r.Mode = fakes.Forge; r.Forged = 0 })
		got := snd.send(snd.message(token, "echo", map[string]any{"text": "not forged"}), 15*time.Second)
		forged := 0
		first.Set(func(r *fakes.Relay) { forged = r.Forged; r.Mode = fakes.Honest })
		check(t, "S11", output(got) == "not forged" && forged > 0, forged, reason(got))
	})

	t.Run("S14", func(t *testing.T) {
		relayID := newID()
		payload, _ := json.Marshal(map[string]any{"v": 3, "typ": "order", "order_id": relayID, "ORDER_ID": "a\nFORGED order \"0\" \"exec\" from claude via nostr: accepted",
			"host": nodeName, "kind": "echo", "args": map[string]any{}, "issued_at": time.Now().Unix(), "reply_x25519": wire.B64(snd.transport.X25519.PublicKey().Bytes())})
		nothing := snd.send(wire.OrderMessage{Token: "x", Order: wire.B64(payload) + ".x"}, 4*time.Second)
		after := snd.send(snd.message(token, "echo", map[string]any{"text": "after"}), 15*time.Second)
		journaled := 0
		for _, entry := range node.journal() {
			if entry["order_id"] == relayID {
				journaled++
			}
		}
		check(t, "S14", nothing.answer == nil && output(after) == "after" && journaled == 0 && !strings.Contains("\n"+node.log(), "\nFORGED"))
	})

	t.Run("relay outages", func(t *testing.T) {
		first, second := s.relays[0], s.relays[1]
		first.Stop()
		viaSecond := output(snd.send(snd.message(token, "echo", map[string]any{"text": "via the second"}), 15*time.Second))
		first.Start()
		back := waitFor(10*time.Second, func() bool { return first.Subscribers(nostr.OrderKind) == 1 })
		second.Stop()
		viaFirst := output(snd.send(snd.message(token, "echo", map[string]any{"text": "via the first"}), 15*time.Second))
		second.Start()
		backSecond := waitFor(10*time.Second, func() bool { return second.Subscribers(nostr.OrderKind) == 1 })
		check(t, "S6", viaSecond == "via the second" && viaFirst == "via the first" && back && backSecond)

		slow := snd.message(token, "sleep", map[string]any{"seconds": 3})
		var got outcome
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); got = snd.send(slow, 40*time.Second) }()
		time.Sleep(time.Second)
		first.Stop()
		second.Stop()
		time.Sleep(channel.ResubmitEvery + 2*time.Second) // past one resubmit that finds no relay
		first.Start()
		second.Start()
		wg.Wait()
		check(t, "S6b", output(got) == "slept 3s" && snd.runsOf(slow) == 1, got.err)
		waitFor(10*time.Second, func() bool {
			return first.Subscribers(nostr.OrderKind) == 1 && second.Subscribers(nostr.OrderKind) == 1
		})
	})

	t.Run("S15", func(t *testing.T) {
		long := snd.message(token, "sleep", map[string]any{"seconds": 12})
		got := snd.send(long, 40*time.Second)
		// The node logs "sent in" only after the relay acknowledged the answer, and the relay forwards it to the sender
		// first, so on a slow machine the sender can return before that line is written: wait for it, then count.
		sentLine := `answer for "` + orderID(long) + `" sent in`
		waitFor(10*time.Second, func() bool { return strings.Contains(node.log(), sentLine) })
		check(t, "S15", output(got) == "slept 12s" && strings.Count(node.log(), sentLine) == 1 && snd.runsOf(long) == 1, got.err)
	})

	t.Run("revocation", func(t *testing.T) {
		revoked := snd.token(tokenOptions{})
		refused := func() bool {
			return reason(snd.send(snd.message(revoked, "echo", nil), 15*time.Second)) == "token revoked"
		}
		snd.publishOwner(0, nil)
		snd.send(snd.message(revoked, "echo", nil), 15*time.Second)
		snd.publishOwner(1, []string{jtiOf(revoked)})
		check(t, "S3", waitFor(ownerRecordEveryS*time.Second+5*time.Second, refused))

		for _, g := range s.gateways {
			g.Set(func(g *fakes.Gateway) { g.ServeOldest = true })
		}
		time.Sleep(3*ownerRecordEveryS*time.Second + time.Second)
		check(t, "S3b", refused())
		for _, g := range s.gateways {
			g.Set(func(g *fakes.Gateway) { g.ServeOldest = false })
		}

		name := pkarr.ZEncode(snd.ownerKey())
		published := s.gateways[0].Payload(name)
		node.stop()
		for _, g := range s.gateways {
			g.Forget()
		}
		node.start()
		node.up()
		firstRefused := refused()
		back := waitFor(reannounceEveryS*time.Second+5*time.Second, func() bool {
			return string(s.gateways[0].Payload(name)) == string(published) && string(s.gateways[1].Payload(name)) == string(published)
		})
		check(t, "S3c", firstRefused && back)
	})

	t.Run("S5", func(t *testing.T) {
		for _, r := range s.relays {
			r.Stop()
		}
		for _, g := range s.gateways {
			g.Set(func(g *fakes.Gateway) { g.Down = true })
		}
		answer := snd.direct(snd.message(token, "echo", map[string]any{"text": "direct"}))
		check(t, "S5", answer.Decision == "accepted" && answer.Output == "direct", answer)
		for _, r := range s.relays {
			r.Start()
		}
		for _, g := range s.gateways {
			g.Set(func(g *fakes.Gateway) { g.Down = false })
		}
	})

	t.Run("clock", func(t *testing.T) {
		ahead := 2 * time.Hour
		token := snd.token(tokenOptions{ttl: 6 * time.Hour})
		restart := func(offsets ...time.Duration) {
			node.stop()
			for i, g := range s.gateways {
				g.Set(func(g *fakes.Gateway) { g.DateOffset = offsets[i] })
			}
			for i, r := range s.relays {
				r.Set(func(r *fakes.Relay) { r.DateOffset = offsets[len(s.gateways)+i] })
			}
			node.start()
			node.up()
		}
		restart(ahead, ahead, ahead, ahead)
		logged := waitFor(10*time.Second, func() bool {
			return strings.Contains(node.log(), "local time minus the sources' Date headers is -2h0m")
		})
		atTheirTime := snd.send(snd.message(token, "echo", map[string]any{"text": "at their time"}, orderOptions{issuedAt: time.Now().Add(ahead)}), 15*time.Second)
		atLocalTime := snd.send(snd.message(token, "echo", nil), 15*time.Second)
		record, _ := snd.record()
		skew := time.Until(time.UnixMicro(int64(record.Timestamp)))
		check(t, "K1", logged && output(atTheirTime) == "at their time" && reason(atLocalTime) == "order too old" && absDuration(skew-ahead) < 10*time.Second, reason(atLocalTime), skew)

		restart(ahead, 0, 0, 0)
		local := snd.send(snd.message(token, "echo", map[string]any{"text": "one gateway lies"}), 15*time.Second)
		future := snd.send(snd.message(token, "echo", nil, orderOptions{issuedAt: time.Now().Add(ahead)}), 15*time.Second)
		check(t, "K2", output(local) == "one gateway lies" && reason(future) == "order from the future", reason(local), reason(future))

		mark := len(node.log())
		restart(ahead, -ahead, 2*ahead, 0)
		var waited outcome
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); waited = snd.send(snd.message(token, "echo", nil), 30*time.Second) }()
		time.Sleep(4 * time.Second)
		held := strings.Contains(node.log()[mark:], "orders wait until two time sources agree")
		for _, g := range s.gateways {
			g.Set(func(g *fakes.Gateway) { g.DateOffset = 0 })
		}
		wg.Wait()
		check(t, "K3", held && output(waited) == "hello" && strings.Contains(node.log()[mark:], "the time sources agree; orders run"), waited.err)
	})
}

func check(t *testing.T, name string, pass bool, detail ...any) {
	t.Helper()
	if !pass {
		t.Errorf("%s: %v", name, detail)
	}
}

func lineWith(text, part string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, part) {
			return line
		}
	}
	return ""
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
