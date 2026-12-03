package node

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// startNode runs a node against h until the test ends; session is its login.json.
func startNode(t *testing.T, h *fakeHub, session login) *rig {
	t.Helper()
	r := prepareNode(t, h, session)
	r.serve()
	return r
}

func prepareNode(t *testing.T, h *fakeHub, session login) *rig {
	t.Helper()
	r := &rig{t: t, dir: filepath.Join(t.TempDir(), "state")}
	writeNodeFiles(t, r.dir, h.url, session)
	h.dir = r.dir
	return r
}

// serve runs the node until the test ends or stop, which waits for serve to return.
func (r *rig) serve() (stop func()) {
	r.t.Helper()
	n, err := open(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	r.node = n
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { n.serve(ctx); close(done) }()
	stop = func() { cancel(); <-done }
	r.t.Cleanup(stop)
	return stop
}

func (r *rig) health() healthReply {
	r.t.Helper()
	recorder := httptest.NewRecorder()
	r.node.healthHandler().ServeHTTP(recorder, httptest.NewRequest("GET", "/health", nil))
	var reply healthReply
	if err := json.Unmarshal(recorder.Body.Bytes(), &reply); err != nil || recorder.Code != 200 {
		r.t.Fatalf("GET /health: %d %s", recorder.Code, recorder.Body)
	}
	return reply
}

func (r *rig) waitHubUp(want bool, within time.Duration) {
	r.t.Helper()
	for deadline := time.Now().Add(within); r.health().HubUp != want; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.t.Fatalf("hub_up stayed %v for %v", !want, within)
		}
	}
}

func (r *rig) storedLogin() login {
	r.t.Helper()
	l, err := loadLogin(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	return l
}

func expectAnswer(t *testing.T, h *fakeHub, row takenOrder, decision, output string) wire.Answer {
	t.Helper()
	got := receive(t, h.answers, 5*time.Second)
	answer := openAnswer(t, got.Signed)
	if got.OrderID != row.OrderID || answer.OrderID != row.OrderID || answer.Decision != decision || answer.Output != output {
		t.Fatalf("node_answer(%s, %+v); want %s with %q for %s", got.OrderID, answer, decision, output, row.OrderID)
	}
	return answer
}

func TestTheNodeLogsInJoinsTakesAndAnswers(t *testing.T) {
	h := newFakeHub(t)
	waiting := signed(t, ownerPriv, order("waiting", nil))
	h.add(waiting)
	r := startNode(t, h, joinedLogin)
	if grant := receive(t, h.grants, 5*time.Second); grant != "password" {
		t.Fatalf("the first login used the %s grant, with no session stored", grant)
	}
	if token := receive(t, h.joins, 5*time.Second); token != "at-1" {
		t.Fatalf("the channel joined with %q", token)
	}
	expectAnswer(t, h, waiting, "accepted", "hi")
	if version := receive(t, h.takes, time.Second); version != Version {
		t.Fatalf("node_take sent the version %q", version)
	}
	r.waitHubUp(true, 5*time.Second)
	if health := r.health(); health.Name != "box" || health.NodeKey != publicKeyText(nodePriv) || health.Version != Version {
		t.Fatalf("/health %+v", health)
	}
	stored := r.storedLogin()
	if stored.AccessToken != "at-1" || stored.RefreshToken != "rt-1" || stored.UserID != testUserID || stored.Email != joinedLogin.Email || stored.Password != joinedLogin.Password {
		t.Fatalf("login.json %+v", stored)
	}
}

func TestOnlyANewOrdersDoorbellTakes(t *testing.T) {
	h := newFakeHub(t)
	startNode(t, h, joinedLogin)
	receive(t, h.joins, 5*time.Second)
	time.Sleep(300 * time.Millisecond) // the takes of the connect, the join reply and Subscribed
	row := signed(t, ownerPriv, order("rung", nil))
	h.add(row)
	h.doorbell(row.OrderID, "taken")
	nothingFor(t, h.answers, 300*time.Millisecond)
	h.doorbell(row.OrderID, "new")
	expectAnswer(t, h, row, "accepted", "hi")
}

// node_take hands out one order: after each answer the node takes again, with no doorbell between.
func TestQueuedOrdersAreTakenOneByOneAfterOneDoorbell(t *testing.T) {
	h := newFakeHub(t)
	startNode(t, h, joinedLogin)
	receive(t, h.joins, 5*time.Second)
	time.Sleep(300 * time.Millisecond) // the takes of the connect, the join reply and Subscribed
	rows := []takenOrder{signed(t, ownerPriv, order("first", nil)), signed(t, ownerPriv, order("second", nil)),
		signed(t, ownerPriv, order("third", nil))}
	h.add(rows...)
	h.doorbell(rows[0].OrderID, "new")
	for _, row := range rows {
		expectAnswer(t, h, row, "accepted", "hi")
	}
}

// After a sleep the session may end before the node's timer says so: a 401 from node_take signs in at once.
func TestA401FromNodeTakeSignsInAndTakesAgain(t *testing.T) {
	h := newFakeHub(t)
	startNode(t, h, joinedLogin)
	receive(t, h.joins, 5*time.Second)
	time.Sleep(300 * time.Millisecond) // the takes of the connect, the join reply and Subscribed
	receive(t, h.grants, time.Second)  // the first login
	h.lock(func() (int, string) { h.expired = 1; return 0, "" })
	row := signed(t, ownerPriv, order("after401", nil))
	h.add(row)
	h.doorbell(row.OrderID, "new")
	if grant := receive(t, h.grants, 5*time.Second); grant != "refresh_token" {
		t.Fatalf("the grant after the 401: %s", grant)
	}
	expectAnswer(t, h, row, "accepted", "hi")
}

func TestAReconnectTakesTheOrderWhoseDoorbellWasMissed(t *testing.T) {
	h := newFakeHub(t)
	r := startNode(t, h, joinedLogin)
	receive(t, h.joins, 5*time.Second)
	r.waitHubUp(true, 5*time.Second)
	time.Sleep(300 * time.Millisecond) // the takes of the connect, the join reply and Subscribed
	h.dropSocket()
	r.waitHubUp(false, 900*time.Millisecond)
	missed := signed(t, ownerPriv, order("missed", nil))
	h.add(missed)
	nothingFor(t, h.answers, 300*time.Millisecond)
	receive(t, h.joins, 3*time.Second) // after the backoff of 1 s
	expectAnswer(t, h, missed, "accepted", "hi")
	r.waitHubUp(true, 5*time.Second)
}

func TestTheStoredSessionIsRefreshedAndWrittenBeforeUse(t *testing.T) {
	h := newFakeHub(t)
	stored := joinedLogin
	stored.AccessToken, stored.RefreshToken, stored.ExpiresAt, stored.UserID = "at-0", "rt-0", time.Now().Add(-time.Minute).Unix(), testUserID
	r := startNode(t, h, stored)
	if grant := receive(t, h.grants, 5*time.Second); grant != "refresh_token" {
		t.Fatalf("the start used the %s grant", grant)
	}
	if token := receive(t, h.joins, 5*time.Second); token != "at-2" {
		t.Fatalf("the channel joined with %q", token)
	}
	if got := r.storedLogin(); got.RefreshToken != "rt-2" || got.Password != joinedLogin.Password {
		t.Fatalf("login.json %+v", got)
	}
}

func TestAFailedRefreshFallsBackToThePassword(t *testing.T) {
	h := newFakeHub(t)
	h.refresh = func() (int, string) {
		return 400, `{"code":400,"error_code":"refresh_token_already_used","msg":"Invalid Refresh Token: Already Used"}`
	}
	h.password = func() (int, string) { return 200, sessionReply("at-3", "rt-3", time.Now().Add(time.Hour)) }
	stored := joinedLogin
	stored.AccessToken, stored.RefreshToken, stored.ExpiresAt, stored.UserID = "at-0", "rt-0", time.Now().Add(time.Hour).Unix(), testUserID
	r := startNode(t, h, stored)
	for _, want := range []string{"refresh_token", "password"} {
		if grant := receive(t, h.grants, 5*time.Second); grant != want {
			t.Fatalf("the grant %s, want %s", grant, want)
		}
	}
	if token := receive(t, h.joins, 5*time.Second); token != "at-3" {
		t.Fatalf("the channel joined with %q", token)
	}
	if got := r.storedLogin(); got.RefreshToken != "rt-3" {
		t.Fatalf("login.json %+v", got)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestARefusedPasswordIsLoggedAndTriedAgainLater(t *testing.T) {
	logged := &lockedBuffer{}
	log.SetOutput(logged)
	previous := loginRetry
	loginRetry = 200 * time.Millisecond
	t.Cleanup(func() { log.SetOutput(os.Stderr); loginRetry = previous })
	h := newFakeHub(t)
	refusals := 1
	h.password = func() (int, string) {
		if refusals > 0 {
			refusals--
			return 400, `{"code":400,"error_code":"invalid_credentials","msg":"Invalid login credentials"}`
		}
		return 200, sessionReply("at-1", "rt-1", time.Now().Add(time.Hour))
	}
	startNode(t, h, joinedLogin)
	receive(t, h.grants, 5*time.Second)
	started := time.Now()
	receive(t, h.grants, 5*time.Second)
	if waited := time.Since(started); waited < 150*time.Millisecond {
		t.Fatalf("tried again after %v, not after %v", waited, loginRetry)
	}
	receive(t, h.joins, 5*time.Second)
	if !strings.Contains(logged.String(), "the hub refused this device's login (removed?)") {
		t.Fatalf("the log:\n%s", logged)
	}
}

// The listener and the worker may both find the session ended; go test -race catches an outage log they share unlocked.
func TestTheListenerAndTheWorkerCanSignInAtOnce(t *testing.T) {
	h := newFakeHub(t)
	failures := 2
	h.password = func() (int, string) {
		if failures > 0 {
			failures--
			return 503, `{"message":"down"}`
		}
		return 200, sessionReply("at-1", "rt-1", time.Now().Add(time.Hour))
	}
	r := prepareNode(t, h, joinedLogin)
	n, err := open(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	var both sync.WaitGroup
	for range 2 {
		both.Go(func() { n.signInUntilDone(context.Background()) })
	}
	both.Wait()
	if n.currentLogin().AccessToken == "" || n.loginFailures.down {
		t.Fatalf("the login %+v, the outage log still down", n.currentLogin())
	}
}

func TestTheSessionIsRefreshedBeforeItExpiresAndSentOnTheChannel(t *testing.T) {
	h := newFakeHub(t)
	h.password = func() (int, string) {
		return 200, sessionReply("at-1", "rt-1", time.Now().Add(refreshBefore+time.Second))
	}
	startNode(t, h, joinedLogin)
	if token := receive(t, h.joins, 5*time.Second); token != "at-1" {
		t.Fatalf("the channel joined with %q", token)
	}
	if token := receive(t, h.tokens, 5*time.Second); token != "at-2" {
		t.Fatalf("the channel got the access token %q", token)
	}
	nothingFor(t, h.joins, 200*time.Millisecond) // the channel stayed open
}

func TestTheAnswerOfACutOrderGoesOutAfterTheLogin(t *testing.T) {
	h := newFakeHub(t)
	r := prepareNode(t, h, joinedLogin)
	row := signed(t, ownerPriv, order("cut", func(o *wire.Order) {
		o.Kind, o.Args = "exec", map[string]json.RawMessage{"cmd": json.RawMessage(`"exit 0"`)}
	}))
	if err := writeJSONFile(filepath.Join(r.dir, runningFile), row); err != nil {
		t.Fatal(err)
	}
	r.serve()
	answer := expectAnswer(t, h, row, "interrupted", "")
	if answer.Reason != "node restarted while running" {
		t.Fatalf("the answer %+v", answer)
	}
}

// node_answer fails while the hub is down, and the node restarts before the hub is back.
func TestAnAnswerNotYetDeliveredGoesOutAfterARestart(t *testing.T) {
	h := newFakeHub(t)
	var down atomic.Bool
	down.Store(true)
	upstream, _ := url.Parse(h.url)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if down.Load() && req.URL.Path == "/rest/v1/rpc/node_answer" {
			http.Error(w, `{"message":"down"}`, http.StatusServiceUnavailable)
			return
		}
		httputil.NewSingleHostReverseProxy(upstream).ServeHTTP(w, req) // the Realtime socket too
	}))
	t.Cleanup(proxy.Close)
	r := &rig{t: t, dir: filepath.Join(t.TempDir(), "state")}
	writeNodeFiles(t, r.dir, proxy.URL, joinedLogin)
	h.dir = r.dir
	row := signed(t, ownerPriv, order("undelivered", nil))
	h.add(row)
	stop := r.serve()
	until(t, func() bool { return strings.Contains(r.read(journalFile), row.OrderID) }, "the node answers the order")
	stop()
	down.Store(false)
	r.serve()
	expectAnswer(t, h, row, "accepted", "hi")
}

func (r *rig) read(name string) string {
	raw, _ := os.ReadFile(filepath.Join(r.dir, name))
	return string(raw)
}

func until(t *testing.T, condition func() bool, what string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !condition(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within 5 s", what)
		}
	}
}

func TestOrdersAreCheckedAgainstTheHubsClock(t *testing.T) {
	h := newFakeHub(t)
	h.hubAhead = time.Hour
	ahead := signed(t, ownerPriv, order("ahead", func(o *wire.Order) { o.IssuedAt += 3600; o.Exp += 3600 }))
	h.add(ahead)
	startNode(t, h, joinedLogin)
	expectAnswer(t, h, ahead, "accepted", "hi")
}

// node_take reports a time 2 h back and hands out, after a restart, an order the node ran before (Node check 5).
func TestAReplayedOrderDoesNotRunAgainAfterARestart(t *testing.T) {
	h := newFakeHub(t)
	h.hubAhead = -2 * time.Hour
	r := prepareNode(t, h, joinedLogin)
	ran := filepath.Join(t.TempDir(), "ran")
	row := signed(t, ownerPriv, order("replayed", func(o *wire.Order) {
		o.IssuedAt, o.Exp = o.IssuedAt-7200, o.Exp-7200
		cmd, _ := json.Marshal("echo ran >> " + ran)
		o.Kind, o.Args = "exec", map[string]json.RawMessage{"cmd": cmd}
	}))
	h.add(row)
	stop := r.serve()
	expectAnswer(t, h, row, "accepted", "")
	stop()
	h.add(row)
	r.serve()
	expectAnswer(t, h, row, "accepted", "")
	if raw, _ := os.ReadFile(ran); strings.Count(string(raw), "ran") != 1 {
		t.Fatalf("the order ran %d times", strings.Count(string(raw), "ran"))
	}
}

// A take reported a time 2 h ahead; after a restart node_take reports the real time, and an order made by it is late.
func TestOrdersAreNeverCheckedAgainstAnEarlierTimeThanATookReported(t *testing.T) {
	h := newFakeHub(t)
	h.hubAhead = 2 * time.Hour
	r := prepareNode(t, h, joinedLogin)
	stop := r.serve()
	until(t, func() bool { return r.read(hubTimeFile) != "" }, "the node keeps the take's time")
	stop()
	h.lock(func() (int, string) { h.hubAhead = 0; return 0, "" })
	row := signed(t, ownerPriv, order("late", nil))
	h.add(row)
	r.serve()
	if answer := expectAnswer(t, h, row, "refused", ""); answer.Reason != "order expired" {
		t.Fatalf("the answer %+v", answer)
	}
}

// The hub's time, 2 h ahead of the local clock, is an hour past the answer's exp; the local time is not.
func TestAnswersAnHourPastTheirExpAreDroppedOnATake(t *testing.T) {
	h := newFakeHub(t)
	h.hubAhead = 2 * time.Hour
	r := prepareNode(t, h, joinedLogin)
	old := answerRecord{OrderID: testID("old"), Answer: "a", Exp: unixSeconds(time.Now()) - 100}
	if err := (&Store{dir: r.dir}).appendLine(answersFile, old); err != nil {
		t.Fatal(err)
	}
	r.serve()
	receive(t, h.takes, 5*time.Second)
	until(t, func() bool { return !strings.Contains(r.read(answersFile), old.OrderID) }, "the take drops the old answer")
}

func TestASessionThatCannotBeWrittenIsNotUsed(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a read-only directory stops neither Windows' writes nor root's")
	}
	h := newFakeHub(t)
	r := prepareNode(t, h, joinedLogin)
	n, err := open(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(r.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(r.dir, 0o700) })
	if err := n.signIn(context.Background()); err == nil {
		t.Fatal("signIn succeeded without writing login.json")
	}
	if got := n.currentLogin(); got != joinedLogin {
		t.Fatalf("the node holds the session it could not write: %+v", got)
	}
}

func TestAStopAnswersTheRunningOrderInterruptedAndReturns(t *testing.T) {
	h := newFakeHub(t)
	long := signed(t, ownerPriv, order("long", func(o *wire.Order) {
		o.Kind, o.Args = "sleep", map[string]json.RawMessage{"seconds": json.RawMessage("30")}
	}))
	h.add(long)
	r := prepareNode(t, h, joinedLogin)
	stop := r.serve()
	until(t, func() bool { return r.read(runningFile) != "" }, "the node writes running.json")

	stopped := time.Now()
	stop()

	if elapsed := time.Since(stopped); elapsed > 5*time.Second {
		t.Fatalf("the stop took %v", elapsed)
	}
	answer := expectAnswer(t, h, long, "interrupted", "")
	if answer.Reason != stoppedWhileRunning || r.read(runningFile) != "" {
		t.Fatalf("answer %+v and running.json %q; want %q and no running.json", answer, r.read(runningFile), stoppedWhileRunning)
	}
}
