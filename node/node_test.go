package node

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

func seed(start byte) ed25519.PrivateKey {
	raw := make([]byte, ed25519.SeedSize)
	for i := range raw {
		raw[i] = start + byte(i)
	}
	return ed25519.NewKeyFromSeed(raw)
}

var (
	ownerPriv = seed(0)
	nodePriv  = seed(32)
)

func testID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:16])
}

// rig is a node in a temporary directory; open has not run until the rig's node is used.
type rig struct {
	t    *testing.T
	dir  string
	node *Node
}

// writeNodeFiles lays out what join writes, for the hub at hubURL.
func writeNodeFiles(t *testing.T, dir, hubURL string, session login) {
	t.Helper()
	mkdir(t, dir, 0o700)
	cfg := Config{Name: "box", OwnerKey: wire.B64(ownerPriv.Public().(ed25519.PublicKey)), Hub: hubURL, HubKey: testHubKey,
		Kinds: []string{"echo", "sleep", "info", "exec"}, HealthAddr: DefaultHealthAddr}
	for name, value := range map[string]any{configFile: cfg, loginFile: session} {
		if err := writeJSONFile(filepath.Join(dir, name), value); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(dir, nodeKeyFile), wire.B64(nodePriv.Seed()), 0o600)
}

func write(t *testing.T, path, content string, mode fs.FileMode) {
	t.Helper()
	mkdir(t, filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // past the umask
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

var joinedLogin = login{Email: "device-box-0123abcd@devices.invalid", Password: "pw-box"}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, dir: filepath.Join(t.TempDir(), "state")}
	writeNodeFiles(t, r.dir, "http://127.0.0.1:9", joinedLogin)
	r.open()
	return r
}

// open opens the node as a start does, and gives it the time of a take.
func (r *rig) open() {
	r.t.Helper()
	n, err := open(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	now := time.Now()
	n.clock.observe(now, now, unixSeconds(now))
	r.node = n
}

// order is an order for this node, signed by the owner, changed by change.
func order(name string, change func(o *wire.Order)) wire.Order {
	now := unixSeconds(time.Now())
	o := wire.Order{V: wire.Version, Typ: "order", OrderID: testID(name), Sub: "alice", Host: "box",
		HostKey: wire.B64(nodePriv.Public().(ed25519.PublicKey)), Kind: "echo", Args: map[string]json.RawMessage{"text": json.RawMessage(`"hi"`)},
		IssuedAt: now, Exp: now + 300}
	if change != nil {
		change(&o)
	}
	return o
}

func signed(t *testing.T, priv ed25519.PrivateKey, payload any) takenOrder {
	t.Helper()
	blob, err := wire.Sign(priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	var head struct {
		OrderID string `json:"order_id"`
	}
	_ = wire.Peek(blob, &head)
	return takenOrder{OrderID: head.OrderID, Signed: blob}
}

// signedRaw signs payload as it is written, for what json.Marshal would not write.
func signedRaw(priv ed25519.PrivateKey, payload string) takenOrder {
	p := wire.B64([]byte(payload))
	return takenOrder{OrderID: testID("the row"), Signed: p + "." + wire.B64(ed25519.Sign(priv, []byte(p)))}
}

func openAnswer(t *testing.T, blob string) wire.Answer {
	t.Helper()
	answer, err := wire.OpenAnswer(nodePriv.Public().(ed25519.PublicKey), blob)
	if err != nil {
		t.Fatalf("the answer %q does not open with the node key: %v", blob, err)
	}
	return answer
}

func (r *rig) answer(row takenOrder) wire.Answer {
	r.t.Helper()
	blob, err := r.node.process(context.Background(), row)
	if err != nil {
		r.t.Fatal(err)
	}
	return openAnswer(r.t, blob)
}

func (r *rig) exec(name string, args map[string]any) wire.Answer {
	r.t.Helper()
	raw := map[string]json.RawMessage{}
	for key, value := range args {
		raw[key], _ = json.Marshal(value)
	}
	return r.answer(signed(r.t, ownerPriv, order(name, func(o *wire.Order) { o.Kind, o.Args = "exec", raw })))
}

func TestEachCheckRefusesWithItsReason(t *testing.T) {
	r := newRig(t)
	id := testID("o")
	raw := func(change ...string) takenOrder {
		payload := `{"v":4,"typ":"order","order_id":"` + id + `","sub":"alice","host":"box","host_key":"k","kind":"echo",` +
			`"args":{},"issued_at":1,"exp":2}`
		for i := 0; i < len(change); i += 2 {
			payload = strings.Replace(payload, change[i], change[i+1], 1)
		}
		return signedRaw(ownerPriv, payload)
	}
	good := func(change func(o *wire.Order)) takenOrder { return signed(t, ownerPriv, order("o", change)) }
	args := func(kind string, args string) func(o *wire.Order) {
		return func(o *wire.Order) {
			o.Kind, o.Args = kind, map[string]json.RawMessage{}
			_ = json.Unmarshal([]byte(args), &o.Args)
		}
	}
	for name, c := range map[string]struct {
		row             takenOrder
		reason, orderID string
		sender          bool
	}{
		"0: not JSON":            {raw(`{"v"`, `not json`), "bad order", "", false},
		"0: an array":            {signedRaw(ownerPriv, `[{"order_id":"`+id+`"}]`), "bad order", "", false},
		"0: a key twice":         {raw(`"exp":2`, `"exp":2,"order_id":"`+testID("other")+`"`), "bad order", "", false},
		"0: a key twice by case": {raw(`"exp":2`, `"exp":2,"Order_ID":"`+testID("other")+`"`), "bad order", "", false},
		"0: an id not hex":       {raw(id, strings.ToUpper(id)), "bad order", "", false},
		"0: a kind of 65 bytes":  {raw(`"echo"`, `"`+strings.Repeat("k", 65)+`"`), "bad order", id, false},
		"1: another key":         {signed(t, seed(64), order("o", nil)), "bad order signature", id, false},
		"1: v 3":                 {good(func(o *wire.Order) { o.V = 3 }), "bad order signature", id, false},
		"1: an answer":           {good(func(o *wire.Order) { o.Typ = "answer" }), "bad order signature", id, false},
		"1: issued_at a string":  {raw(`"issued_at":1`, `"issued_at":"1"`), "bad order signature", id, false},
		"2: another host":        {good(func(o *wire.Order) { o.Host = "other" }), "wrong host", id, true},
		"2: another node key":    {good(func(o *wire.Order) { o.HostKey = wire.B64(make([]byte, 32)) }), "wrong host", id, true},
		"3: expired":             {good(func(o *wire.Order) { o.Exp = unixSeconds(time.Now()) - 1 }), "order expired", id, true},
		"3: from the future":     {good(func(o *wire.Order) { o.IssuedAt += 120; o.Exp += 120 }), "order from the future", id, true},
		"4: a kind of another":   {good(func(o *wire.Order) { o.Kind = "reboot" }), "kind not allowed on this host", id, true},
		"6: echo without text":   {good(args("echo", `{"x":1}`)), "bad args", id, true},
		"6: echo with text null": {good(args("echo", `{"text":null}`)), "bad args", id, true},
		"6: sleep over an hour":  {good(args("sleep", `{"seconds":3601}`)), "bad args", id, true},
		"6: exec without cmd":    {good(args("exec", `{}`)), "bad args", id, true},
		"6: exec timeout 601":    {good(args("exec", `{"cmd":"true","timeout_s":601}`)), "bad args", id, true},
	} {
		t.Run(name, func(t *testing.T) {
			r.node.answers = map[string]answerRecord{} // each case uses the id o
			answer := r.answer(c.row)
			if answer.Decision != "refused" || answer.Reason != c.reason || answer.OrderID != c.orderID || answer.Host != "box" ||
				(answer.Sender != nil) != c.sender || answer.ExitCode != nil || answer.Output != "" {
				t.Fatalf("answer %+v, want refused %q for the order id %q, a sender: %v", answer, c.reason, c.orderID, c.sender)
			}
			if c.sender && *answer.Sender != "alice" {
				t.Fatalf("the sender %q", *answer.Sender)
			}
		})
	}
}

func TestAKindTheDeviceDoesNotAllowIsRefused(t *testing.T) {
	r := newRig(t)
	r.node.cfg.Kinds = []string{"info"}
	if answer := r.answer(signed(t, ownerPriv, order("o", nil))); answer.Reason != "kind not allowed on this host" {
		t.Fatalf("an echo on a device that allows info: %+v", answer)
	}
}

func TestEchoSleepAndInfoRun(t *testing.T) {
	r := newRig(t)
	if answer := r.answer(signed(t, ownerPriv, order("echo", nil))); answer.Decision != "accepted" || answer.Output != "hi" ||
		answer.Sender == nil || *answer.Sender != "alice" || answer.OrderID != testID("echo") || answer.ExitCode != nil {
		t.Fatalf("echo: %+v", answer)
	}
	sleep := signed(t, ownerPriv, order("sleep", func(o *wire.Order) {
		o.Kind, o.Args = "sleep", map[string]json.RawMessage{"seconds": json.RawMessage(`0.05`)}
	}))
	if answer := r.answer(sleep); answer.Decision != "accepted" || answer.Output != "slept 0.05s" {
		t.Fatalf("sleep: %+v", answer)
	}
	info := r.answer(signed(t, ownerPriv, order("info", func(o *wire.Order) { o.Kind = "info" })))
	var facts map[string]any
	if err := json.Unmarshal([]byte(info.Output), &facts); err != nil || info.Decision != "accepted" || len(facts) != 10 || facts["node_version"] != Version {
		t.Fatalf("info: %+v (%v)", info, err)
	}
}

func TestARepeatIsAnsweredFromTheStoreAndNotRunAgain(t *testing.T) {
	r := newRig(t)
	ran := filepath.Join(t.TempDir(), "ran")
	row := signed(t, ownerPriv, order("once", func(o *wire.Order) {
		o.Kind, o.Args = "exec", map[string]json.RawMessage{"cmd": json.RawMessage(`"echo ran >> ` + strings.ReplaceAll(ran, `\`, `\\`) + `"`)}
	}))
	first, err := r.node.process(context.Background(), row)
	if err != nil {
		t.Fatal(err)
	}
	if answer := openAnswer(t, first); answer.Decision != "accepted" || answer.ExitCode == nil || *answer.ExitCode != 0 {
		t.Fatalf("the first run: %+v", answer)
	}
	again, err := r.node.process(context.Background(), row)
	if err != nil || again != first {
		t.Fatalf("the repeat got %q (%v), not the first answer", again, err)
	}
	r.open() // a restart reads answers.jsonl
	afterRestart, err := r.node.process(context.Background(), row)
	if err != nil || afterRestart != first {
		t.Fatalf("the repeat after a restart got %q (%v), not the first answer", afterRestart, err)
	}
	if raw, _ := os.ReadFile(ran); strings.Count(string(raw), "ran") != 1 {
		t.Fatalf("the command ran %d times", strings.Count(string(raw), "ran"))
	}
	journal, _ := os.ReadFile(filepath.Join(r.dir, journalFile))
	if lines := strings.Count(string(journal), `"decision":"accepted"`); lines != 3 {
		t.Fatalf("the journal has %d lines for the order and its repeats:\n%s", lines, journal)
	}
}

func TestAnOrderACrashCutIsAnsweredInterruptedAtTheStart(t *testing.T) {
	r := newRig(t)
	row := signed(t, ownerPriv, order("cut", func(o *wire.Order) {
		o.Kind, o.Args = "exec", map[string]json.RawMessage{"cmd": json.RawMessage(`"exit 0"`)}
	}))
	if err := r.node.store.saveRunning(row); err != nil {
		t.Fatal(err)
	}
	r.open()
	if len(r.node.unsent) != 1 || r.node.unsent[0].orderID != row.OrderID {
		t.Fatalf("unsent %+v", r.node.unsent)
	}
	answer := openAnswer(t, r.node.unsent[0].answer)
	if answer.Decision != "interrupted" || answer.Reason != "node restarted while running" || answer.Sender == nil ||
		*answer.Sender != "alice" || answer.OrderID != testID("cut") || answer.ExitCode != nil {
		t.Fatalf("the answer %+v", answer)
	}
	if _, err := os.Stat(filepath.Join(r.dir, runningFile)); err != nil {
		t.Fatalf("running.json goes before the answer is delivered: %v", err)
	}
	if again := r.answer(row); again.Decision != "interrupted" {
		t.Fatalf("the cut order was run after the restart: %+v", again)
	}
}

// Node checks 0-1 keep no answer; the refusal the hub did not get before a restart is the one sent after it.
func TestARefusalOfChecks0And1UndeliveredBeforeARestartIsSentAfterIt(t *testing.T) {
	for reason, row := range map[string]takenOrder{
		"bad order":           signedRaw(ownerPriv, `{"order_id":"`+testID("o")+`","kind":"echo","kind":"exec"}`),
		"bad order signature": signed(t, seed(64), order("o", nil)),
	} {
		t.Run(reason, func(t *testing.T) {
			r := newRig(t)
			refused, err := r.node.process(context.Background(), row) // node_answer did not take it: running.json stays
			if err != nil {
				t.Fatal(err)
			}
			if answer := openAnswer(t, refused); answer.Decision != "refused" || answer.Reason != reason {
				t.Fatalf("before the restart: %+v", answer)
			}
			r.open()
			if len(r.node.unsent) != 1 || r.node.unsent[0].orderID != row.OrderID {
				t.Fatalf("unsent %+v", r.node.unsent)
			}
			if again := r.node.unsent[0].answer; again != refused {
				t.Fatalf("after the restart the node sends %+v, not the refusal %+v", openAnswer(t, again), openAnswer(t, refused))
			}
		})
	}
}

func TestAnswersAnHourPastTheLatestHubTimeAreDroppedAtTheStart(t *testing.T) {
	r := newRig(t)
	now := unixSeconds(time.Now()) + 7200 // the hub's latest time, 2 h ahead of the local one
	if err := r.node.store.saveHubTime(now); err != nil {
		t.Fatal(err)
	}
	lines := []answerRecord{{OrderID: testID("old"), Answer: "a", Exp: now - 3601}, {OrderID: testID("kept"), Answer: "b", Exp: now - 3500}}
	for _, line := range lines {
		if err := r.node.store.appendLine(answersFile, line); err != nil {
			t.Fatal(err)
		}
	}
	r.open()
	if _, kept := r.node.answers[testID("kept")]; !kept || len(r.node.answers) != 1 {
		t.Fatalf("the answers kept: %+v", r.node.answers)
	}
	raw, _ := os.ReadFile(filepath.Join(r.dir, answersFile))
	if strings.Contains(string(raw), testID("old")) || !strings.Contains(string(raw), testID("kept")) {
		t.Fatalf("answers.jsonl:\n%s", raw)
	}
}

func TestATornLastLineIsCut(t *testing.T) {
	r := newRig(t)
	whole := `{"order_id":"` + testID("a") + `","answer":"x","exp":` + "9999999999}\n"
	write(t, filepath.Join(r.dir, answersFile), whole+`{"order_id":"`, 0o600)
	write(t, filepath.Join(r.dir, journalFile), "{\"at\":1}\n{\"at\":", 0o600)
	r.open()
	for name, want := range map[string]string{answersFile: whole, journalFile: "{\"at\":1}\n"} {
		if raw, _ := os.ReadFile(filepath.Join(r.dir, name)); string(raw) != want {
			t.Errorf("%s is %q, want %q", name, raw, want)
		}
	}
}
