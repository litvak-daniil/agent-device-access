package node

import (
	"bytes"
	"crypto/ed25519"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// signRaw signs payload bytes as they are, so a test can send JSON that a Go map cannot hold (a repeated key).
func signRaw(priv ed25519.PrivateKey, raw string) string {
	p := wire.B64([]byte(raw))
	return p + "." + wire.B64(ed25519.Sign(priv, []byte(p)))
}

// logCapture collects the standard logger's output; the node's goroutines may write while a test reads.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *logCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

func (c *logCapture) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func captureLog(t *testing.T) *logCapture {
	capture := &logCapture{}
	log.SetOutput(capture)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return capture
}

// assertNoForgedLine: every line the node logs starts with the logger's date; a line that starts with the text an
// attacker put into an id was forged.
func assertNoForgedLine(t *testing.T, capture *logCapture) {
	t.Helper()
	for _, line := range strings.Split(capture.text(), "\n") {
		if strings.HasPrefix(line, "FORGED") {
			t.Fatalf("an id started a log line of its own: %q\nlog:\n%s", line, capture.text())
		}
	}
}

func assertNothingStored(t *testing.T, r *rig) {
	t.Helper()
	if r.node.runs != 0 || len(r.node.handled) != 0 || len(r.node.journalCopy()) != 0 {
		t.Fatalf("runs %d, handled %d, journal %d; want nothing", r.node.runs, len(r.node.handled), len(r.node.journalCopy()))
	}
	for _, name := range []string{answersFile, journalFile} {
		if _, err := os.Stat(filepath.Join(r.dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s exists: %v", name, err)
		}
	}
}

// TestOrderWithoutAValidIDIsRefusedAndLeavesNothing: the review's wedge came from a payload where the relay and the
// node read different ids; every such payload is refused before it can enter the store, the journal or the outbox.
func TestOrderWithoutAValidIDIsRefusedAndLeavesNothing(t *testing.T) {
	hexID := testID("valid")
	rest := `"host":"box","kind":"echo","args":{"text":"hi"},"issued_at":1800000000,"reply_x25519":"` + wire.B64(make([]byte, 32)) + `"`
	payloads := map[string]string{
		"id with a percent escape":        `{"v":1,"typ":"order","order_id":"%zz",` + rest + `}`,
		"id with a newline":               `{"v":1,"typ":"order","order_id":"a\nb",` + rest + `}`,
		"id in upper case":                `{"v":1,"typ":"order","order_id":"` + strings.ToUpper(hexID) + `",` + rest + `}`,
		"id one character short":          `{"v":1,"typ":"order","order_id":"` + hexID[1:] + `",` + rest + `}`,
		"id a number":                     `{"v":1,"typ":"order","order_id":5,` + rest + `}`,
		"no id":                           `{"v":1,"typ":"order",` + rest + `}`,
		"ORDER_ID next to order_id":       `{"v":1,"typ":"order","order_id":"` + hexID + `","ORDER_ID":"a\nFORGED",` + rest + `}`,
		"Order_Id next to order_id":       `{"v":1,"typ":"order","order_id":"` + hexID + `","Order_Id":"` + testID("other") + `",` + rest + `}`,
		"order_id twice":                  `{"v":1,"typ":"order","order_id":"` + hexID + `","order_id":"` + testID("other") + `",` + rest + `}`,
		"kind spelled with a Kelvin sign": `{"v":1,"typ":"order","order_id":"` + hexID + `","Kind":"exec",` + rest + `}`,
		"not an object":                   `["order_id"]`,
		"data after the object":           `{"v":1,"typ":"order","order_id":"` + hexID + `",` + rest + `}{}`,
	}
	for name, payload := range payloads {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			// Signed by the sender, under a valid token: the id rule comes before every signature check.
			msg := orderMessage(r.token(nil), signRaw(r.sender.priv, payload))
			handled, err := r.node.Handle(msg, "relay")
			if err != nil {
				t.Fatal(err)
			}
			var answer wire.Answer
			if err := wire.Open(r.node.pub, handled.answer, &answer); err != nil {
				t.Fatal(err)
			}
			if orderID := handled.orderID; orderID != "" || handled.send || answer.OrderID != "" || answer.Decision != "refused" || answer.Reason != "bad order id" || answer.Sender != nil {
				t.Fatalf("id %q, answer %+v; want refused / bad order id with no id", orderID, answer)
			}
			assertNothingStored(t, r)
		})
	}
}

// TestTheLinkSendsNoAnswerForAnOrderWithoutAValidID: the answer to an order whose payload names no valid id is not
// queued for the relays, so the answer queued after it is the first one waiting.
func TestTheLinkSendsNoAnswerForAnOrderWithoutAValidID(t *testing.T) {
	r := newRig(t)
	link := newLink(r.node)
	poisoned := `{"v":3,"typ":"order","order_id":"` + testID("p") + `","ORDER_ID":"a\nb","host":"box","kind":"echo","args":{},"issued_at":1800000000}`
	link.work <- workItem{msg: orderMessage("x", signRaw(r.sender.priv, poisoned)), route: route{nostr: "aa", event: "bb"}}
	link.work <- workItem{msg: orderMessage(r.token(nil), r.order("good", nil)), route: route{nostr: "aa", event: "cc"}}
	close(link.work)
	link.workLoop()
	if head, ok := link.out.head(); !ok || head.orderID != testID("good") || len(link.out.pending) != 1 {
		t.Fatalf("pending %+v; want only the good order's answer", link.out.pending)
	}
}

// TestUnattributedRefusalIsAnsweredButNotStored: an order whose token the owner did not sign is answered, leaves no
// answer, journal entry or log of it on disk, and does not take its id from the real order sent later.
func TestUnattributedRefusalIsAnsweredButNotStored(t *testing.T) {
	r := newRig(t)
	stranger := newParty(t)
	junkToken := r.sign(stranger.priv, map[string]any{"v": 3, "typ": "token", "sub": "x", "sender_key": wire.B64(r.sender.pub),
		"hosts": r.hosts("box"), "kinds": []string{"echo"}, "exp": testNow + 60, "jti": testID("j9")})
	real := r.order("real", map[string]any{"args": map[string]any{"text": "real"}})
	junk := r.handle(orderMessage(junkToken, real))
	if junk.Decision != "refused" || junk.Reason != "bad token signature" || junk.Sender != nil || junk.OrderID != testID("real") {
		t.Fatalf("junk answer %+v", junk)
	}
	assertNothingStored(t, r)
	first := r.handle(orderMessage(r.token(nil), real))
	if first.Decision != "accepted" || first.Output != "real" || r.node.runs != 1 {
		t.Fatalf("the real order after a junk copy got %+v, runs %d; want it run", first, r.node.runs)
	}
	// Once the real order is handled, a junk copy gets its answer again.
	if again := r.handle(orderMessage("x", real)); again.Decision != "accepted" || again.Output != "real" || r.node.runs != 1 {
		t.Fatalf("a junk copy after the real order got %+v, runs %d", again, r.node.runs)
	}
}

// TestIDsWithANewlineCannotForgeALogLine: the payload id and the kind are logged with %q.
func TestIDsWithANewlineCannotForgeALogLine(t *testing.T) {
	capture := captureLog(t)
	r := newRig(t)
	payload := `{"v":3,"typ":"order","order_id":"` + testID("k") + `","host":"box","kind":"x\nFORGED kind","args":{},"issued_at":1800000000,"reply_x25519":"` + wire.B64(make([]byte, 32)) + `"}`
	r.handle(orderMessage("x", signRaw(r.sender.priv, payload)))
	if !strings.Contains(capture.text(), `"x\nFORGED kind"`) {
		t.Fatalf("the quoted kind is not in the log:\n%s", capture.text())
	}
	assertNoForgedLine(t, capture)
}

// TestTheFieldsReadBeforeTheChecksAreBounded (review finding 2): the kind and the reply key are read from the payload
// before any signature is checked and written to the log, the journal and answers.jsonl; a payload whose kind is not a
// string of 1-64 bytes, or whose reply_x25519 is not b64 of 32 bytes, is refused at check 0 and leaves nothing.
func TestTheFieldsReadBeforeTheChecksAreBounded(t *testing.T) {
	big := strings.Repeat("A", 30000)
	reply := wire.B64(make([]byte, 32))
	for name, fields := range map[string]map[string]any{
		"a kind of 30,000 bytes":     {"kind": big, "reply_x25519": reply},
		"a kind of 65 bytes":         {"kind": strings.Repeat("k", 65), "reply_x25519": reply},
		"an empty kind":              {"kind": "", "reply_x25519": reply},
		"a kind that is a number":    {"kind": 5, "reply_x25519": reply},
		"no kind":                    {"reply_x25519": reply},
		"no reply key":               {"kind": "echo"},
		"a reply key of 30,000":      {"kind": "echo", "reply_x25519": big},
		"a reply key of 31 bytes":    {"kind": "echo", "reply_x25519": wire.B64(make([]byte, 31))},
		"a reply key that is null":   {"kind": "echo", "reply_x25519": nil},
		"a reply key that is a list": {"kind": "echo", "reply_x25519": []string{reply}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			payload := map[string]any{"v": 3, "typ": "order", "order_id": testID("bounded"), "host": "box", "args": map[string]any{"text": "hi"}, "issued_at": testNow}
			for key, value := range fields {
				payload[key] = value
			}
			// Under an expired pass, the cheapest way in: no sender seed is needed to reach check 2.
			for _, token := range []string{r.token(nil), r.token(map[string]any{"exp": testNow - 86400*365})} {
				handled, err := r.node.Handle(orderMessage(token, r.sign(r.sender.priv, payload)), "nostr")
				var answer wire.Answer
				if err != nil || wire.Open(r.node.pub, handled.answer, &answer) != nil {
					t.Fatalf("no signed answer: %v", err)
				}
				if answer.Reason != "bad order id" || answer.OrderID != "" || handled.send {
					t.Fatalf("answer %+v send %v; want refused / bad order id, not sent", answer, handled.send)
				}
			}
			assertNothingStored(t, r)
		})
	}
	r := newRig(t)
	edge := r.sign(r.sender.priv, map[string]any{"v": 3, "typ": "order", "order_id": testID("edge"), "host": "box",
		"kind": strings.Repeat("k", 64), "reply_x25519": reply, "args": map[string]any{}, "issued_at": testNow})
	if answer := r.handle(orderMessage(r.token(nil), edge)); answer.Reason != "kind not in token" {
		t.Fatalf("a kind of 64 bytes: %+v", answer)
	}
}
