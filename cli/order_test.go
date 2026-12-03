package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// device plays the device after the CLI joined: each step changes the row and rings the CLI's doorbell.
func (f *fakeHub) device(steps func(f *fakeHub, id string)) {
	f.with(func() {
		f.onOrder = func(f *fakeHub, id string) {
			go func() {
				f.waitJoined()
				steps(f, id)
			}()
		}
	})
}

func takeAndAnswer(key ed25519.PrivateKey, answer wire.Answer) func(f *fakeHub, id string) {
	return func(f *fakeHub, id string) {
		f.setStatus(id, "taken")
		f.change(id)
		f.answer(id, key, answer)
		f.change(id)
	}
}

func TestExecPrintsTheOutputAndExitsWithTheDevicesCode(t *testing.T) {
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.subscribe = false }) // only the change frames lead to the reads
	f.device(takeAndAnswer(f.node, accepted("hello\n", 3)))
	code, stdout, stderr := runMain("exec", testDevice, "--timeout-s", "30", "--agent", "claude", "--", "echo", "hello")
	if code != 3 || stdout != "hello\n" || stderr != "" {
		t.Fatalf("exec exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(f.body("POST /functions/v1/hub/order")), &body); err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(body); string(got) != `{"agent":"claude","args":{"cmd":"echo hello","timeout_s":30},"device":"jetson-1","kind":"exec"}` {
		t.Errorf("the order's body %s", got)
	}
	calls := strings.Join(f.called(), "\n")
	for _, want := range []string{"JOIN UPDATE public.hub_orders asked_by=eq." + testUserID, "&select=status,signed", "GET /rest/v1/hub_answers?order_id=eq."} {
		if !strings.Contains(calls, want) {
			t.Errorf("no call with %q:\n%s", want, calls)
		}
	}
	if f.count("POST /rest/v1/rpc/order_ring") != 0 {
		t.Errorf("an order taken at once was rung:\n%s", calls)
	}
}

func TestARefusalOrAnInterruptionExits255(t *testing.T) {
	sender := "alice"
	for _, c := range []struct {
		answer wire.Answer
		says   string
	}{
		{wire.Answer{Decision: "refused", Reason: "kind not allowed on this host", Sender: &sender}, "device-access: jetson-1 refused the order: kind not allowed on this host"},
		{wire.Answer{Decision: "refused", Reason: "bad order signature"}, "device-access: jetson-1 refused the order: bad order signature"},
		{wire.Answer{Decision: "interrupted", Reason: "timed out", Sender: &sender, Output: "half"}, "device-access: jetson-1 interrupted the order: timed out"},
	} {
		f := newFakeHub(t)
		f.loggedIn(t)
		f.device(takeAndAnswer(f.node, c.answer))
		code, stdout, stderr := runMain("exec", testDevice, "--", "sleep", "100")
		if code != execFailed || stdout != c.answer.Output || strings.TrimSpace(stderr) != c.says {
			t.Errorf("exec exit %d, stdout %q, stderr %q; want %q", code, stdout, stderr, c.says)
		}
	}
}

func TestAnAnswerNotSignedForThisOrderByTheNodeKeyIsNotTaken(t *testing.T) {
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		steps func(f *fakeHub, id string)
		says  string
	}{
		"another key": {func(f *fakeHub, id string) { takeAndAnswer(stranger, accepted("pwned\n", 0))(f, id) },
			"is not signed by jetson-1's node key (bad signed blob): it is not taken"},
		"another order": {func(f *fakeHub, id string) {
			f.setStatus(id, "taken")
			other := accepted("old\n", 0)
			other.V, other.Typ, other.OrderID, other.Host = wire.Version, "answer", strings.Repeat("0", 32), testDevice
			signed, _ := wire.Sign(f.node, other)
			f.with(func() { f.orders[id].answer, f.orders[id].status = signed, "answered" })
			f.change(id)
		}, `the answer jetson-1's node key signed is for order "00000000000000000000000000000000" of "jetson-1", not for order`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHub(t)
			f.loggedIn(t)
			f.device(c.steps)
			code, stdout, stderr := runMain("exec", testDevice, "--", "id")
			if code != execFailed || stdout != "" || !strings.Contains(stderr, c.says) {
				t.Fatalf("exec exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
		})
	}
}

func TestAnOrderNobodyTakesIsRungThenExpires(t *testing.T) {
	shortDelays(t)
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.orderLife = 500 * time.Millisecond })
	start := time.Now()
	code, stdout, stderr := runMain("info", testDevice)
	if code != 1 || stdout != "" || !strings.HasSuffix(stderr, "device-access: expired: jetson-1 did not take the order in time: it was away or busy with another order\n") {
		t.Fatalf("info exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if took := time.Since(start); took < 400*time.Millisecond {
		t.Errorf("gave up after %s, before the order's exp", took)
	}
	said := "jetson-1 has not taken the order yet (last seen 2025-12-03 10:00:00 UTC ("
	if strings.Count(stderr, said) != 1 {
		t.Errorf("stderr says %q not once:\n%s", said, stderr)
	}
	if rings := f.count("POST /rest/v1/rpc/order_ring"); rings < 3 {
		t.Errorf("%d rings in 500 ms, one at 50 ms and every 100 ms after", rings)
	}
	if body := f.body("POST /rest/v1/rpc/order_ring"); !strings.HasPrefix(body, `{"p_order_id":"`) {
		t.Errorf("order_ring's body %s", body)
	}
}

func TestAnExecNobodyTakesExits255(t *testing.T) {
	shortDelays(t)
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.orderLife = 200 * time.Millisecond })
	code, stdout, stderr := runMain("exec", testDevice, "--", "true")
	if code != execFailed || stdout != "" || !strings.HasSuffix(stderr, "device-access: expired: jetson-1 did not take the order in time: it was away or busy with another order\n") {
		t.Fatalf("exec exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// The hub's clock is an hour off the local one either way: the order still lives its exp - issued_at from the moment
// /order answered, and the ring says when that ends on the local clock.
func TestTheWaitCountsTheOrdersLifeOnTheLocalClock(t *testing.T) {
	shortDelays(t)
	for _, skew := range []time.Duration{-time.Hour, time.Hour} {
		t.Run(skew.String(), func(t *testing.T) {
			f := newFakeHub(t)
			f.loggedIn(t)
			f.with(func() { f.orderLife, f.skew = 500*time.Millisecond, skew })
			start := time.Now()
			code, _, stderr := runMain("info", testDevice)
			took := time.Since(start)
			if code != 1 || !strings.HasSuffix(stderr, "device-access: expired: jetson-1 did not take the order in time: it was away or busy with another order\n") {
				t.Fatalf("info exit %d, stderr %q", code, stderr)
			}
			if took < 450*time.Millisecond || took > 5*time.Second {
				t.Errorf("gave up after %s; the order lives 500 ms", took)
			}
			until := start.Add(500 * time.Millisecond).UTC()
			if !strings.Contains(stderr, "waiting until "+until.Format("15:04:05 UTC")) &&
				!strings.Contains(stderr, "waiting until "+until.Add(time.Second).Format("15:04:05 UTC")) {
				t.Errorf("the ring does not say the local end %s:\n%s", until.Format("15:04:05.000"), stderr)
			}
		})
	}
}

// A taken order whose answer comes after the CLI saw it taken plus timeout_s and the grace, but before its exp plus
// them, is still waited for: the device may have taken it just before its exp.
func TestATakenOrderIsWaitedForUntilItsExpPlusTimeoutAndGrace(t *testing.T) {
	shortDelays(t)
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.orderLife, f.skew = time.Second, time.Hour })
	f.device(func(f *fakeHub, id string) {
		f.setStatus(id, "taken")
		f.change(id)
		time.Sleep(time.Second + answerGrace/2) // past taken + timeout_s 0 + grace, before exp + grace
		f.answer(id, f.node, accepted("late\n", 0))
		f.change(id)
	})
	code, stdout, stderr := runMain("info", testDevice)
	if code != 0 || stdout != "late\n\n" {
		t.Fatalf("info exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestAnOrderWhoseLifeIsNotOneTheCLIWaitsForIsNotWaitedFor(t *testing.T) {
	for _, life := range []time.Duration{0, -time.Second, 2 * time.Hour} {
		f := newFakeHub(t)
		f.loggedIn(t)
		f.with(func() { f.orderLife = life })
		code, _, stderr := runMain("info", testDevice)
		if code != 1 || !strings.Contains(stderr, "from issued_at to exp, not more than 0 and at most 1 hour") {
			t.Errorf("an order living %s: info exit %d, stderr %q", life, code, stderr)
		}
	}
}

func TestATakenOrderWithoutAnAnswerEnds(t *testing.T) {
	shortDelays(t)
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.orderLife = 200 * time.Millisecond })
	f.device(func(f *fakeHub, id string) {
		f.setStatus(id, "taken")
		f.change(id)
	})
	code, _, stderr := runMain("exec", testDevice, "--timeout-s", "1", "--", "sleep", "5")
	if code != execFailed || !strings.Contains(stderr, "device-access: taken, no answer: jetson-1 took order ") {
		t.Fatalf("exec exit %d: %s", code, stderr)
	}
}

// The device takes and answers before the CLI's channel is subscribed, and no change frame comes.
func TestAChangeBeforeTheSubscriptionIsCaughtByTheReadAfterIt(t *testing.T) {
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() {
		f.onOrder = func(f *fakeHub, id string) {
			f.setStatus(id, "taken")
			f.answer(id, f.node, accepted(`{"hostname":"jetson-1"}`, 0))
		}
	})
	code, stdout, stderr := runMain("info", testDevice)
	if code != 0 || stdout != "{\"hostname\":\"jetson-1\"}\n" || stderr != "" {
		t.Fatalf("info exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if f.count("POST /rest/v1/rpc/order_ring") != 0 {
		t.Error("the order was rung")
	}
}

func TestTheWaitSurvivesOneClosedSocket(t *testing.T) {
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.subscribe = false })
	f.device(func(f *fakeHub, id string) {
		f.setStatus(id, "taken")
		f.closeSockets()
		f.waitJoined()
		f.answer(id, f.node, accepted("back\n", 0))
		f.change(id)
	})
	code, stdout, stderr := runMain("exec", testDevice, "--", "true")
	if code != 0 || stdout != "back\n" {
		t.Fatalf("exec exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if joins := f.count("JOIN "); joins != 2 {
		t.Errorf("%d joins", joins)
	}
}

// CONTRACT.md "Realtime": after any close the CLI reconnects with backoff, and reads the row after each reconnect.
func TestTheWaitReconnectsAfterEveryCloseAndReadsTheRowEachTime(t *testing.T) {
	shortBackoff(t)
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.subscribe = false }) // no read follows a subscription: only the reconnects and the frames read
	f.device(func(f *fakeHub, id string) {
		f.setStatus(id, "taken")
		for range 3 {
			f.closeSockets()
			f.waitJoined()
		}
		f.answer(id, f.node, accepted("after three closes\n", 0))
		f.change(id)
	})
	code, stdout, stderr := runMain("exec", testDevice, "--", "true")
	if code != 0 || stdout != "after three closes\n" {
		t.Fatalf("exec exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if joins, reads := f.count("JOIN "), f.count("GET /rest/v1/hub_orders?"); joins != 4 || reads < 5 {
		t.Errorf("%d joins and %d reads of the row; want 4 joins, and a read after /order, after each reconnect and on the change", joins, reads)
	}
}

// With Realtime down for the whole wait, the reads after the attempts to reconnect find the answer before the deadline.
func TestAWaitWithoutRealtimeFindsTheAnswerByTheReadsAfterItsAttempts(t *testing.T) {
	shortBackoff(t)
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() {
		f.noSocket = true
		f.onOrder = func(f *fakeHub, id string) {
			go func() {
				time.Sleep(300 * time.Millisecond)
				f.answer(id, f.node, accepted("no doorbell\n", 0))
			}()
		}
	})
	start := time.Now()
	code, stdout, stderr := runMain("exec", testDevice, "--", "true")
	if code != 0 || stdout != "no doorbell\n" {
		t.Fatalf("exec exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the answer came after %s: the reads after the attempts did not find it", took)
	}
	if f.count("JOIN ") != 0 {
		t.Error("a socket joined while Realtime was down")
	}
}

// waitFor polls until condition holds, for the device's steps.
func waitFor(t *testing.T, condition func() bool) {
	for deadline := time.Now().Add(5 * time.Second); !condition(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Error("not within 5 s")
			return
		}
	}
}

func TestAReadThatDoesNotReachTheHubIsTriedAgain(t *testing.T) {
	shortBackoff(t)
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.subscribe = false }) // only the change frames lead to the reads
	f.device(func(f *fakeHub, id string) {
		waitFor(t, func() bool { return f.count("GET /rest/v1/hub_orders?") > 0 }) // the read that gives the deadlines
		f.with(func() { f.down["GET /rest/v1/hub_orders"] = 2 })
		takeAndAnswer(f.node, accepted("after two 503\n", 0))(f, id)
	})
	code, stdout, stderr := runMain("exec", testDevice, "--", "true")
	if code != 0 || stdout != "after two 503\n" {
		t.Fatalf("exec exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestARingThatDoesNotReachTheHubIsRungAgain(t *testing.T) {
	shortDelays(t)
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.down["POST /rest/v1/rpc/order_ring"] = 1 })
	f.device(func(f *fakeHub, id string) {
		waitFor(t, func() bool { return f.count("POST /rest/v1/rpc/order_ring") > 1 })
		takeAndAnswer(f.node, accepted("rung twice\n", 0))(f, id)
	})
	code, stdout, stderr := runMain("exec", testDevice, "--", "true")
	if code != 0 || stdout != "rung twice\n" {
		t.Fatalf("exec exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// Removing the member or the device deletes its orders: order_ring then answers 400 "not your order".
func TestAnOrderDeletedWhileItWaitsSaysSo(t *testing.T) {
	shortDelays(t)
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.subscribe = false })
	f.device(func(f *fakeHub, id string) {
		waitFor(t, func() bool { return f.count("GET /rest/v1/hub_orders?") > 0 })
		f.with(func() { delete(f.orders, id) })
	})
	code, stdout, stderr := runMain("exec", testDevice, "--", "true")
	if code != execFailed || stdout != "" || !strings.HasSuffix(stderr, " any more: the device or your login was removed meanwhile\n") {
		t.Fatalf("exec exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestAWaitWhoseReadsNeverReachTheHubSaysSoAtItsDeadline(t *testing.T) {
	shortDelays(t)
	shortBackoff(t)
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() { f.orderLife = 300 * time.Millisecond })
	f.device(func(f *fakeHub, id string) {
		waitFor(t, func() bool { return f.count("GET /rest/v1/hub_orders?") > 0 })
		f.with(func() { f.down["GET /rest/v1/hub_orders"] = 1000 })
		f.setStatus(id, "taken")
		f.change(id)
	})
	code, _, stderr := runMain("exec", testDevice, "--timeout-s", "1", "--", "true")
	if code != execFailed || !strings.Contains(stderr, "the hub could not be reached to read order ") || !strings.Contains(stderr, "503") {
		t.Fatalf("exec exit %d, stderr %q", code, stderr)
	}
}

func TestTheWaitRefreshesTheSessionAndGivesTheSocketItsToken(t *testing.T) {
	f := newFakeHub(t)
	f.with(func() { f.life = refreshBefore + 2*time.Second })
	f.loggedIn(t)
	f.device(func(f *fakeHub, id string) {
		time.Sleep(3 * time.Second)
		takeAndAnswer(f.node, accepted("", 0))(f, id)
	})
	if code, _, stderr := runMain("exec", testDevice, "--", "true"); code != 0 {
		t.Fatalf("exec exit %d: %s", code, stderr)
	}
	if f.count("POST /auth/v1/token?grant_type=refresh_token") == 0 || f.count("REALTIME access_token access-") == 0 {
		t.Fatalf("no refresh, or no new token on the socket:\n%s", strings.Join(f.called(), "\n"))
	}
}

func TestARefusalOfTheHubSaysItsReason(t *testing.T) {
	for _, c := range []struct {
		status    int
		body, say string
	}{
		{403, `{"error":"your rule does not name the device jetson-1"}`, "device-access: the hub refused: your rule does not name the device jetson-1\n"},
		{403, `{"error":"the owner's calls need a session that used the second factor: log in again with your TOTP code"}`,
			"device-access: the hub refused: the owner's calls need a session that used the second factor: log in again with your TOTP code\n"},
		{401, `{"error":"the access token is not valid or has expired: log in again"}`,
			"device-access: the hub refused the session (the access token is not valid or has expired: log in again): run device-access login\n"},
		{404, `{"error":"no device jetson-1"}`, "device-access: the hub answered 404: no device jetson-1\n"},
	} {
		f := newFakeHub(t)
		f.loggedIn(t)
		f.with(func() { f.replies["/order"] = fakeReply{c.status, c.body} })
		code, stdout, stderr := runMain("exec", testDevice, "--", "true")
		if code != execFailed || stdout != "" || stderr != c.say {
			t.Errorf("exec exit %d, stdout %q, stderr %q; want %q", code, stdout, stderr, c.say)
		}
	}
}
