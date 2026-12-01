package node

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/clock"

	"github.com/litvak-daniil/agent-device-access/wire"
)

const testNow = 1_800_000_000.0

// fixedClock is the node's clock stopped at testNow, settled: two sources agree on it. Their answers came half a
// second after their Date second began, so the corrected time is testNow exactly.
func fixedClock() *clock.Clock {
	monotonic := 500 * time.Millisecond
	clk := &clock.Clock{Local: func() time.Time { return time.Unix(testNow, 0) }, Monotonic: func() time.Duration { return monotonic }}
	for _, source := range []string{"g1", "g2"} {
		clk.Observe(source, time.Unix(testNow, 0).UTC().Format(http.TimeFormat))
	}
	monotonic = 0
	return clk
}

type party struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newParty(t *testing.T) party {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return party{pub, priv}
}

type rig struct {
	t       *testing.T
	owner   party
	sender  party
	nodeKey party
	reply   *ecdh.PrivateKey // the sender's X25519 key, named in its orders
	dir     string
	node    *Node
}

func newRig(t *testing.T) *rig {
	reply, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, owner: newParty(t), sender: newParty(t), nodeKey: newParty(t), reply: reply, dir: t.TempDir()}
	r.restart()
	return r
}

// restart replaces the node by a new one on the same state directory, as a process restart would.
func (r *rig) restart() {
	cfg := Config{Name: "box", OwnerKey: r.owner.pub, AllowedKinds: map[string]bool{"echo": true, "sleep": true, "info": true, "exec": true}}
	store, err := openStore(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	node, err := newNode(cfg, r.nodeKey.priv, store, fixedClock())
	if err != nil {
		r.t.Fatal(err)
	}
	r.node = node
}

func (r *rig) sign(key ed25519.PrivateKey, payload map[string]any) string {
	blob, err := wire.Sign(key, payload)
	if err != nil {
		r.t.Fatal(err)
	}
	return blob
}

func (r *rig) token(overrides map[string]any) string {
	payload := map[string]any{"v": 3, "typ": "token", "sub": "claude", "sender_key": wire.B64(r.sender.pub),
		"hosts": r.hosts("box"), "kinds": []string{"echo", "sleep", "info", "exec"}, "exp": testNow + 3600, "jti": testID("j1")}
	for key, value := range overrides {
		payload[key] = value
	}
	return r.sign(r.owner.priv, payload)
}

func orderMessage(token, order string) wire.OrderMessage {
	return wire.OrderMessage{Token: token, Order: order}
}

// testID is a valid order id (32 lowercase hex characters) named by a short label.
func testID(label string) string {
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:16])
}

// hosts is a token's hosts list naming the rig's node under each name given.
func (r *rig) hosts(names ...string) []map[string]string {
	entries := []map[string]string{}
	for _, name := range names {
		entries = append(entries, map[string]string{"name": name, "key": wire.B64(r.nodeKey.pub)})
	}
	return entries
}

func (r *rig) order(label string, overrides map[string]any) string {
	payload := map[string]any{"v": 3, "typ": "order", "order_id": testID(label), "host": "box", "kind": "echo",
		"args": map[string]any{"text": "hi"}, "issued_at": testNow, "reply_x25519": wire.B64(r.reply.PublicKey().Bytes())}
	for key, value := range overrides {
		payload[key] = value
	}
	return r.sign(r.sender.priv, payload)
}

func (r *rig) handle(msg wire.OrderMessage) wire.Answer {
	handled, err := r.node.Handle(msg, "direct")
	if err != nil {
		r.t.Fatal(err)
	}
	var answer wire.Answer
	if err := wire.Open(r.node.pub, handled.answer, &answer); err != nil {
		r.t.Fatalf("answer is not signed by the node: %v", err)
	}
	return answer
}

func TestBlobRoundTrip(t *testing.T) {
	key := newParty(t)
	blob, err := wire.Sign(key.priv, map[string]any{"hello": "world"})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]string
	if err := wire.Open(key.pub, blob, &out); err != nil || out["hello"] != "world" {
		t.Fatalf("round trip failed: %v %v", err, out)
	}
	if strings.ContainsAny(blob, "=+/") {
		t.Fatalf("blob is not base64url without padding: %s", blob)
	}
}

func TestBlobWithChangedPayloadFails(t *testing.T) {
	key := newParty(t)
	blob, _ := wire.Sign(key.priv, map[string]any{"amount": 1})
	other, _ := wire.Sign(key.priv, map[string]any{"amount": 2})
	forged := strings.SplitN(other, ".", 2)[0] + "." + strings.SplitN(blob, ".", 2)[1]
	var out map[string]any
	if wire.Open(key.pub, forged, &out) == nil {
		t.Fatal("a blob with a swapped payload part was accepted")
	}
	if wire.Open(newParty(t).pub, blob, &out) == nil {
		t.Fatal("a blob was accepted under another key")
	}
}

func TestOrderChecks(t *testing.T) {
	r := newRig(t)
	stranger := newParty(t)
	otherOwnerToken := r.sign(stranger.priv, map[string]any{"v": 3, "typ": "token", "sub": "x", "sender_key": wire.B64(r.sender.pub),
		"hosts": r.hosts("box"), "kinds": []string{"echo"}, "exp": testNow + 60, "jti": testID("j9")})
	anotherDevice := []map[string]string{{"name": "box", "key": wire.B64(stranger.pub)}}

	cases := []struct {
		name       string
		msg        wire.OrderMessage
		wantReason string
		wantSender any // nil or the sub
	}{
		{"ok", orderMessage(r.token(nil), r.order("a1", nil)), "", "claude"},
		{"bad token signature", orderMessage(otherOwnerToken, r.order("a2", nil)), "bad token signature", nil},
		{"token expired", orderMessage(r.token(map[string]any{"exp": testNow}), r.order("a3", nil)), "token expired", "claude"},
		{"a token of contract v2", orderMessage(r.token(map[string]any{"v": 1}), r.order("a0", nil)), "bad token signature", nil},
		{"bad order signature", orderMessage(r.token(nil), r.sign(stranger.priv, map[string]any{"v": 3, "typ": "order", "order_id": testID("a4"), "host": "box", "kind": "echo", "args": map[string]any{"text": "x"}, "issued_at": testNow})), "bad order signature", "claude"},
		{"wrong host", orderMessage(r.token(nil), r.order("a5", map[string]any{"host": "other"})), "wrong host", "claude"},
		{"host not in token", orderMessage(r.token(map[string]any{"hosts": r.hosts("other")}), r.order("a6", nil)), "host not in token", "claude"},
		{"the token names this name with another device key", orderMessage(r.token(map[string]any{"hosts": anotherDevice}), r.order("a61", nil)), "host not in token", "claude"},
		{"kind not in token", orderMessage(r.token(map[string]any{"kinds": []string{"sleep"}}), r.order("a7", nil)), "kind not in token", "claude"},
		{"kind not allowed on this host", orderMessage(r.token(map[string]any{"kinds": []string{"rm"}}), r.order("a8", map[string]any{"kind": "rm"})), "kind not allowed on this host", "claude"},
		{"order too old", orderMessage(r.token(nil), r.order("a9", map[string]any{"issued_at": testNow - 601})), "order too old", "claude"},
		{"order from the future", orderMessage(r.token(nil), r.order("b1", map[string]any{"issued_at": testNow + 61})), "order from the future", "claude"},
		// Two faults at once: the earlier check must win.
		{"token expired beats bad order signature", orderMessage(r.token(map[string]any{"exp": testNow - 1}), r.sign(stranger.priv, map[string]any{"v": 3, "typ": "order", "order_id": testID("b2"), "host": "box", "kind": "echo", "issued_at": testNow})), "token expired", "claude"},
		{"wrong host beats kind not in token", orderMessage(r.token(map[string]any{"kinds": []string{}}), r.order("b3", map[string]any{"host": "other"})), "wrong host", "claude"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			answer := r.handle(c.msg)
			if answer.Reason != c.wantReason {
				t.Fatalf("reason %q, want %q", answer.Reason, c.wantReason)
			}
			wantDecision := "refused"
			if c.wantReason == "" {
				wantDecision = "accepted"
			}
			if answer.Decision != wantDecision {
				t.Fatalf("decision %q, want %q", answer.Decision, wantDecision)
			}
			switch want := c.wantSender.(type) {
			case nil:
				if answer.Sender != nil {
					t.Fatalf("sender %q, want null", *answer.Sender)
				}
			case string:
				if answer.Sender == nil || *answer.Sender != want {
					t.Fatalf("sender %v, want %q", answer.Sender, want)
				}
			}
		})
	}
}

func TestRevokedTokenIsRefused(t *testing.T) {
	r := newRig(t)
	if taken, err := r.node.revocations.Offer(r.ownerRecord(10, 5, testID("j1"))); !taken || err != nil {
		t.Fatalf("an owner record was not taken: %v", err)
	}
	if taken, _ := r.node.revocations.Offer(r.ownerRecord(9, 6)); taken {
		t.Fatal("a record with a lower timestamp replaced the newer one")
	}
	if taken, _ := r.node.revocations.Offer(r.ownerRecord(10, 6)); taken {
		t.Fatal("a record with the same timestamp replaced the one held")
	}
	if taken, _ := r.node.revocations.Offer(signedRecord(t, newParty(t).priv, r.owner.pub, 99, ownerEntries(7))); taken {
		t.Fatal("a record not signed by the owner was taken")
	}
	answer := r.handle(orderMessage(r.token(nil), r.order("c1", nil)))
	if answer.Reason != "token revoked" {
		t.Fatalf("reason %q, want token revoked", answer.Reason)
	}
}

func TestDuplicateOrderIsNotExecutedTwice(t *testing.T) {
	r := newRig(t)
	msg := orderMessage(r.token(nil), r.order("d1", map[string]any{"args": map[string]any{"text": "once"}}))
	first := r.handle(msg)
	second := r.handle(msg)
	if r.node.runs != 1 {
		t.Fatalf("order executed %d times, want 1", r.node.runs)
	}
	firstJSON, _ := json.Marshal(first)
	secondJSON, _ := json.Marshal(second)
	if string(firstJSON) != string(secondJSON) || first.Output != "once" {
		t.Fatalf("repeat got a different answer: %+v vs %+v", first, second)
	}
	if got := len(r.node.journalCopy()); got != 1 {
		t.Fatalf("journal has %d entries, want 1 (repeats are not journaled)", got)
	}
}

func TestSleepPrintsNumberAsReceived(t *testing.T) {
	r := newRig(t)
	answer := r.handle(orderMessage(r.token(nil), r.order("e1", map[string]any{"kind": "sleep", "args": json.RawMessage(`{"seconds":0}`)})))
	if answer.Output != "slept 0s" {
		t.Fatalf("output %q, want %q", answer.Output, "slept 0s")
	}
}

func TestJournalHoldsNoSecrets(t *testing.T) {
	r := newRig(t)
	token := r.token(nil)
	r.handle(orderMessage(token, r.order("f1", nil)))
	raw, _ := json.Marshal(r.node.journalCopy())
	if strings.Contains(string(raw), strings.SplitN(token, ".", 2)[1]) || strings.Contains(string(raw), wire.B64(r.sender.pub)) {
		t.Fatal("journal contains token signature or key")
	}
}

func TestRestartKeepsFirstAnswer(t *testing.T) {
	r := newRig(t)
	message := orderMessage(r.token(nil), r.order("g1", map[string]any{"args": map[string]any{"text": "first"}}))
	first := r.handle(message)
	r.restart()
	if second := r.handle(message); second.Output != "first" || second.Decision != first.Decision {
		t.Fatalf("after restart the repeat got %+v, want the first answer %+v", second, first)
	}
	changed := orderMessage(r.token(nil), r.order("g1", map[string]any{"args": map[string]any{"text": "second"}}))
	if other := r.handle(changed); other.Reason != "order id already used by another order" || other.Output != "" {
		t.Fatalf("a changed copy under the id got %+v", other)
	}
	if r.node.runs != 0 {
		t.Fatalf("repeat after restart was executed")
	}
	if got := len(r.node.journalCopy()); got != 1 {
		t.Fatalf("journal has %d entries after restart, want 1 (persisted, repeat not added)", got)
	}
}

func TestLeftoverRunningFileGivesInterrupted(t *testing.T) {
	r := newRig(t)
	msg := orderMessage(r.token(nil), r.order("h1", map[string]any{"args": map[string]any{"text": "side effect"}}))
	if err := r.node.store.saveRunning(runningOrder{OrderID: testID("h1"), Message: msg, Path: "nostr"}); err != nil {
		t.Fatal(err)
	}
	r.restart()
	if r.node.runs != 0 {
		t.Fatal("the cut order was executed again")
	}
	if _, err := os.Stat(filepath.Join(r.dir, runningFile)); !os.IsNotExist(err) {
		t.Fatalf("running.json was not removed: %v", err)
	}
	journal := r.node.journalCopy()
	if len(journal) != 1 || journal[0].Decision != "interrupted" || journal[0].Reason != "node restarted while running" || journal[0].Sender == nil || *journal[0].Sender != "claude" || journal[0].Path != "nostr" {
		t.Fatalf("journal %+v", journal)
	}
	// A sender repeating the order gets the interrupted answer, and nothing runs.
	answer := r.handle(msg)
	if answer.Decision != "interrupted" || r.node.runs != 0 {
		t.Fatalf("repeat got %+v, runs %d", answer, r.node.runs)
	}
}

func (r *rig) exec(id string, args map[string]any) wire.Answer {
	return r.handle(orderMessage(r.token(nil), r.order(id, map[string]any{"kind": "exec", "args": args})))
}

func TestEchoAnswerHasNullExitCode(t *testing.T) {
	r := newRig(t)
	answer := r.handle(orderMessage(r.token(nil), r.order("k1", nil)))
	if answer.ExitCode != nil {
		t.Fatalf("exit_code %d on an echo answer, want null", *answer.ExitCode)
	}
}

func TestExecReturnsCombinedOutputAndExitCode(t *testing.T) {
	r := newRig(t)
	answer := r.exec("x1", map[string]any{"cmd": "echo out; echo err >&2; pwd; exit 3"})
	if answer.Decision != "accepted" || answer.ExitCode == nil || *answer.ExitCode != 3 {
		t.Fatalf("answer %+v, want accepted with exit code 3", answer)
	}
	if answer.Output != "out\nerr\n/\n" {
		t.Fatalf("output %q, want stdout and stderr combined and the working directory /", answer.Output)
	}
}

func TestExecShellKilledBySignalReports128PlusSignal(t *testing.T) {
	r := newRig(t)
	answer := r.exec("x2", map[string]any{"cmd": "kill -9 $$"})
	if answer.ExitCode == nil || *answer.ExitCode != 128+9 {
		t.Fatalf("answer %+v, want exit code 137", answer)
	}
}

func TestExecTimeoutKillsTheProcessGroup(t *testing.T) {
	r := newRig(t)
	marker := filepath.Join(t.TempDir(), "survived")
	started := time.Now()
	// The background child would write the marker after 2 s if the group kill missed it.
	answer := r.exec("x3", map[string]any{"cmd": "(sleep 2; touch " + marker + ") & echo started; sleep 30", "timeout_s": 1})
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("a 1 s timeout took %v", elapsed)
	}
	if answer.Decision != "interrupted" || answer.Reason != "timed out" || answer.ExitCode != nil || answer.Output != "started\n" {
		t.Fatalf("answer %+v, want interrupted / timed out with the output so far", answer)
	}
	time.Sleep(3 * time.Second)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("a child of the timed-out command kept running: %v", err)
	}
}

func TestExecKeepsTheTailOfLongOutput(t *testing.T) {
	r := newRig(t)
	answer := r.exec("x4", map[string]any{"cmd": "head -c 70000 /dev/zero | tr '\\000' a; echo END"})
	header := "[device-access: output cut to its last 65536 of 70004 bytes]\n"
	if !strings.HasPrefix(answer.Output, header) || !strings.HasSuffix(answer.Output, "aaaEND\n") {
		t.Fatalf("output starts %q and ends %q", answer.Output[:60], answer.Output[len(answer.Output)-10:])
	}
	if len(answer.Output) != len(header)+execOutputLimit {
		t.Fatalf("output is %d bytes, want the header plus %d", len(answer.Output), execOutputLimit)
	}
}

func TestExecBackgroundChildDoesNotHoldTheAnswer(t *testing.T) {
	r := newRig(t)
	started := time.Now()
	answer := r.exec("x5", map[string]any{"cmd": "sleep 20 & echo done"})
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Fatalf("the answer waited %v for a background child", elapsed)
	}
	if answer.Decision != "accepted" || answer.ExitCode == nil || *answer.ExitCode != 0 || answer.Output != "done\n" {
		t.Fatalf("answer %+v", answer)
	}
}

func TestExecBadArgs(t *testing.T) {
	r := newRig(t)
	cases := map[string]map[string]any{
		"no cmd":            {},
		"empty cmd":         {"cmd": ""},
		"cmd not a string":  {"cmd": 5},
		"timeout zero":      {"cmd": "true", "timeout_s": 0},
		"timeout above 600": {"cmd": "true", "timeout_s": 601},
		"timeout a string":  {"cmd": "true", "timeout_s": "60"},
		"timeout a float":   {"cmd": "true", "timeout_s": 1.5},
		"timeout null":      {"cmd": "true", "timeout_s": nil},
	}
	index := 0
	for name, args := range cases {
		index++
		t.Run(name, func(t *testing.T) {
			answer := r.exec(fmt.Sprintf("y%d", index), args)
			if answer.Decision != "refused" || answer.Reason != "bad args" {
				t.Fatalf("answer %+v, want refused / bad args", answer)
			}
		})
	}
	if r.node.runs != len(cases) {
		t.Fatalf("runs %d", r.node.runs)
	}
}

func TestExecRefusedWhenTheTokenLacksIt(t *testing.T) {
	r := newRig(t)
	answer := r.handle(orderMessage(r.token(map[string]any{"kinds": []string{"info"}}), r.order("z1", map[string]any{"kind": "exec", "args": map[string]any{"cmd": "true"}})))
	if answer.Reason != "kind not in token" || r.node.runs != 0 {
		t.Fatalf("answer %+v runs %d", answer, r.node.runs)
	}
}

func TestInfoReportsTheFields(t *testing.T) {
	r := newRig(t)
	answer := r.handle(orderMessage(r.token(nil), r.order("i1", map[string]any{"kind": "info", "args": map[string]any{}})))
	var facts map[string]any
	if err := json.Unmarshal([]byte(answer.Output), &facts); err != nil {
		t.Fatalf("output is not JSON: %q", answer.Output)
	}
	for _, key := range []string{"hostname", "os", "arch", "kernel", "uptime_s", "load1", "mem_total_mb", "mem_available_mb", "root_free_mb", "node_version"} {
		if _, ok := facts[key]; !ok {
			t.Fatalf("field %s missing in %v", key, facts)
		}
	}
	if len(facts) != 10 || facts["os"] != runtime.GOOS || facts["node_version"] != Version || facts["root_free_mb"] == nil {
		t.Fatalf("facts %v", facts)
	}
	nullable := map[string]bool{} // on Linux every fact is read
	if runtime.GOOS == "darwin" {
		nullable = map[string]bool{"uptime_s": true, "load1": true, "mem_total_mb": true, "mem_available_mb": true}
	}
	for key, value := range facts {
		if (value == nil) != nullable[key] {
			t.Fatalf("field %s is %v on %s", key, value, runtime.GOOS)
		}
	}
}

func (r *rig) invite(overrides map[string]any) string {
	payload := map[string]any{"v": 3, "typ": "invite", "name": "box", "owner_key": wire.B64(r.owner.pub), "invite_seed": wire.B64(newParty(r.t).priv.Seed()),
		"gateways": []string{"https://gateway.example"}, "relays": []string{"wss://relay.example"}, "kinds": []string{"info", "exec"}, "exp": testNow + 60}
	for key, value := range overrides {
		payload[key] = value
	}
	return r.sign(r.owner.priv, payload)
}

func TestInviteChecks(t *testing.T) {
	r := newRig(t)
	invite, err := wire.OpenInvite(r.invite(nil))
	if err != nil || invite.Name != "box" || len(invite.Kinds) != 2 || checkInviteExpiry(invite, time.Unix(testNow, 0)) != nil {
		t.Fatalf("a valid invite: %+v %v", invite, err)
	}
	expired, _ := wire.OpenInvite(r.invite(map[string]any{"exp": testNow}))
	if err := checkInviteExpiry(expired, time.Unix(testNow, 0)); err == nil || !strings.Contains(err.Error(), "expired at") {
		t.Fatalf("an expired invite: %v", err)
	}
	stranger := newParty(t)
	signedByStranger := r.sign(stranger.priv, map[string]any{"v": 3, "typ": "invite", "name": "box", "owner_key": wire.B64(r.owner.pub),
		"invite_seed": wire.B64(stranger.priv.Seed()), "gateways": []string{"https://g"}, "relays": []string{"wss://r"}, "kinds": []string{"info"}, "exp": testNow + 60})
	cases := map[string]struct {
		blob string
		want string
	}{
		"cut short":           {r.invite(nil)[:40], "does not parse"},
		"signed by another":   {signedByStranger, "signature does not check"},
		"an invite of v2":     {r.invite(map[string]any{"v": 1}), "not an invite of contract v3"},
		"a token":             {r.invite(map[string]any{"typ": "token"}), "not an invite"},
		"bad name":            {r.invite(map[string]any{"name": "a/b"}), "is not 1-64 letters"},
		"no invite seed":      {r.invite(map[string]any{"invite_seed": "short"}), "invite_seed is not b64 of 32 bytes"},
		"no gateway":          {r.invite(map[string]any{"gateways": []string{}}), "names no URL"},
		"gateway not https":   {r.invite(map[string]any{"gateways": []string{"wss://g"}}), "is not a http:// or https:// URL"},
		"no relay":            {r.invite(map[string]any{"relays": []string{}}), "names no URL"},
		"relay not websocket": {r.invite(map[string]any{"relays": []string{"https://r"}}), "is not a ws:// or wss:// URL"},
		"a comma in a relay":  {r.invite(map[string]any{"relays": []string{"wss://a,wss://b"}}), "is not a ws:// or wss:// URL"},
		"unknown kind":        {r.invite(map[string]any{"kinds": []string{"rm"}}), "unknown kind"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := wire.OpenInvite(c.blob); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want it to say %q", err, c.want)
			}
		})
	}
}

func TestEnvTextAndUnitText(t *testing.T) {
	r := newRig(t)
	invite, err := wire.OpenInvite(r.invite(map[string]any{"gateways": []string{"https://g1", "http://g2:1"}, "relays": []string{"ws://a:1", "wss://b"}}))
	if err != nil {
		t.Fatal(err)
	}
	want := "NODE_NAME=box\nOWNER_KEY=" + wire.B64(r.owner.pub) + "\nPKARR_GATEWAYS=https://g1,http://g2:1\nNOSTR_RELAYS=ws://a:1,wss://b\n" +
		"NODE_STATE_DIR=/var/lib/device-access\nDIRECT_ADDR=127.0.0.1:7701\nALLOWED_KINDS=info,exec\nOWNER_RECORD_EVERY_S=300\nREANNOUNCE_EVERY_S=3600\n"
	if got := envText(invite); got != want {
		t.Fatalf("env text:\n%s\nwant:\n%s", got, want)
	}
	for _, line := range []string{"EnvironmentFile=/etc/device-access/node.env", "ExecStart=/usr/local/bin/device-access run", "Restart=always",
		"RestartSec=1", "StartLimitIntervalSec=0", "WantedBy=multi-user.target"} {
		if !strings.Contains(unitText, line+"\n") {
			t.Fatalf("unit text lacks %q", line)
		}
	}
}

func TestACopyWithAnotherReplyKeyGetsNoOutput(t *testing.T) {
	r := newRig(t)
	real := orderMessage(r.token(nil), r.order("r1", map[string]any{"kind": "exec", "args": map[string]any{"cmd": "echo secret"}}))
	first, err := r.node.Handle(real, "nostr")
	if err != nil || first.reply != wire.B64(r.reply.PublicKey().Bytes()) {
		t.Fatalf("first answer: reply %q err %v", first.reply, err)
	}
	thief, _ := ecdh.X25519().GenerateKey(rand.Reader)
	unsigned := wire.B64([]byte(fmt.Sprintf(`{"v":3,"typ":"order","order_id":%q,"host":"box","kind":"exec","args":{},"issued_at":%v,"reply_x25519":%q}`,
		testID("r1"), testNow, wire.B64(thief.PublicKey().Bytes())))) + ".x"
	for _, restart := range []bool{false, true} {
		if restart {
			r.restart()
		}
		stolen, err := r.node.Handle(orderMessage("x", unsigned), "nostr")
		var answer wire.Answer
		if err != nil || stolen.send || wire.Open(r.node.pub, stolen.answer, &answer) != nil || answer.Output != "" {
			t.Fatalf("restart %v: a copy with the thief's key got %+v send %v (err %v)", restart, answer, stolen.send, err)
		}
		again, err := r.node.Handle(real, "nostr")
		if err != nil || again.answer != first.answer || again.reply != first.reply || !again.send {
			t.Fatalf("restart %v: the real copy got another answer or key (err %v)", restart, err)
		}
	}
}

// TestARepeatMustBeTheSameSignedOrder: a copy that names a handled id with another payload gets no stored answer, is
// not stored itself, and the real copy still gets its first answer.
func TestARepeatMustBeTheSameSignedOrder(t *testing.T) {
	r := newRig(t)
	real := orderMessage(r.token(nil), r.order("same", map[string]any{"kind": "exec", "args": map[string]any{"cmd": "echo secret"}}))
	first := r.handle(real)
	unsigned := wire.B64([]byte(fmt.Sprintf(`{"v":3,"typ":"order","order_id":%q,"host":"box","kind":"exec","args":{},"issued_at":%v}`, testID("same"), testNow))) + ".x"
	for _, copyOf := range []wire.OrderMessage{orderMessage("x", unsigned), orderMessage(real.Token, unsigned)} {
		other := r.handle(copyOf)
		if other.Decision != "refused" || other.Reason != "order id already used by another order" || other.Sender != nil || other.Output != "" {
			t.Fatalf("a copy with another payload got %+v", other)
		}
	}
	r.restart()
	if again := r.handle(real); again.Output != first.Output || again.Decision != "accepted" || r.node.runs != 0 {
		t.Fatalf("the real copy after a restart got %+v", again)
	}
	if got := len(r.node.journalCopy()); got != 1 {
		t.Fatalf("journal has %d entries", got)
	}
}

// TestRefusalsBeforeTheOrderSignatureAreNotStored (review finding 2): an expired or revoked pass, or a valid pass with
// an order its sender did not sign, needs no sender seed; such refusals are answered (the channel sends them) and
// logged, but leave nothing on disk or in memory, and a later copy is refused again by the same check.
func TestRefusalsBeforeTheOrderSignatureAreNotStored(t *testing.T) {
	capture := captureLog(t)
	r := newRig(t)
	if taken, err := r.node.revocations.Offer(r.ownerRecord(10, 5, testID("revoked"))); !taken || err != nil {
		t.Fatalf("the owner record was not taken: %v", err)
	}
	stranger := newParty(t)
	cases := map[string]wire.OrderMessage{
		"token expired":       orderMessage(r.token(map[string]any{"exp": testNow - 86400*365}), r.order("expired", nil)),
		"token revoked":       orderMessage(r.token(map[string]any{"jti": testID("revoked")}), r.order("revoked", nil)),
		"bad order signature": orderMessage(r.token(nil), r.sign(stranger.priv, map[string]any{"v": 3, "typ": "order", "order_id": testID("unsigned"), "host": "box", "kind": "echo", "args": map[string]any{}, "issued_at": testNow})),
	}
	for reason, msg := range cases {
		for range 20 {
			handled, err := r.node.Handle(msg, "nostr")
			var answer wire.Answer
			if err != nil || wire.Open(r.node.pub, handled.answer, &answer) != nil || !handled.send {
				t.Fatalf("%s: no answer to send (err %v)", reason, err)
			}
			if answer.Decision != "refused" || answer.Reason != reason || answer.Sender == nil || *answer.Sender != "claude" || answer.OrderID == "" {
				t.Fatalf("%s: answer %+v", reason, answer)
			}
		}
		if !strings.Contains(capture.text(), "from claude via nostr: refused "+reason+"; not stored") {
			t.Fatalf("%s: not logged as not stored:\n%s", reason, capture.text())
		}
	}
	assertNothingStored(t, r)
}

// TestARefusalThatALaterCopyWouldNotGetIsRemembered: an order from the future that the sender was told is refused
// must never run, also once the corrected time has come close to its issued_at.
func TestARefusalThatALaterCopyWouldNotGetIsRemembered(t *testing.T) {
	r := newRig(t)
	monotonic := 500 * time.Millisecond
	clk := &clock.Clock{Local: func() time.Time { return time.Unix(testNow, 0) }, Monotonic: func() time.Duration { return monotonic }}
	for _, source := range []string{"g1", "g2"} {
		clk.Observe(source, time.Unix(testNow, 0).UTC().Format(http.TimeFormat))
	}
	monotonic = 0
	r.node.clock = clk
	early := orderMessage(r.token(nil), r.order("early", map[string]any{"issued_at": testNow + 120}))
	if answer := r.handle(early); answer.Reason != "order from the future" {
		t.Fatalf("answer %+v", answer)
	}
	monotonic = 120 * time.Second
	if answer := r.handle(early); answer.Reason != "order from the future" || r.node.runs != 0 || len(r.node.journalCopy()) != 1 {
		t.Fatalf("120 s later the copy got %+v, runs %d", answer, r.node.runs)
	}
	r.restart()
	if answer := r.handle(early); answer.Reason != "order from the future" || r.node.runs != 0 {
		t.Fatalf("after a restart the copy got %+v, runs %d", answer, r.node.runs)
	}
}
