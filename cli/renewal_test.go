package cli

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/envelope"
	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/nostr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// renewalItem is the store item renewal:<name> as docs/issuer.md, "Renewal", documents it. The tests read it
// strictly, so that a renamed or an added field fails here.
type renewalItem struct {
	Jti       string   `json:"jti"`
	SenderKey string   `json:"sender_key"`
	Devices   []string `json:"devices"`
	Kinds     []string `json:"kinds"`
	Days      int      `json:"days"`
	Agent     string   `json:"agent,omitempty"`
	Granted   int64    `json:"granted"`
	Via       string   `json:"via,omitempty"`
	FailedAt  int64    `json:"failed_at,omitempty"`
	Failure   string   `json:"failure,omitempty"`
	Off       string   `json:"off,omitempty"`
}

func readRenewalItem(t *testing.T, store fileStore, name string) (renewalItem, bool) {
	t.Helper()
	text, found, err := store.Read("renewal:" + name)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		return renewalItem{}, false
	}
	raw, err := wire.Unb64(text)
	if err != nil {
		t.Fatalf("renewal:%s is not b64: %v", name, err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	var item renewalItem
	if err := decoder.Decode(&item); err != nil {
		t.Fatalf("renewal:%s is not the documented JSON: %v (%s)", name, err, raw)
	}
	return item, true
}

func writeRenewalItem(t *testing.T, store fileStore, name string, item renewalItem) {
	t.Helper()
	if err := writeJSON(store, "renewal:"+name, item); err != nil {
		t.Fatal(err)
	}
}

// requestGranted runs `request` against the fake inside the rule, with the pass signed as if granted ago and the
// stored grant time moved back as much: the store then looks as it would ago after a real grant. It returns the user
// the pass was kept for.
func requestGranted(t *testing.T, f *fakeIssuer, store fileStore, ago time.Duration, args ...string) identity {
	t.Helper()
	f.with(func() { f.grantAtOnce, f.issuedAgo = true, ago })
	code, stdout, stderr := runMain(append([]string{"request"}, args...)...)
	f.with(func() { f.issuedAgo = 0 })
	if code != 0 || !strings.HasPrefix(stdout, "pass of ") {
		t.Fatalf("request %v exit %d: %q %s", args, code, stdout, stderr)
	}
	id, err := loadIdentity(store, "")
	if err != nil {
		t.Fatal(err)
	}
	item, found := readRenewalItem(t, store, id.name)
	if !found {
		t.Fatalf("request kept the pass of %s without the item renewal:%s", id.name, id.name)
	}
	if item.Jti != id.token.Jti || item.SenderKey != id.token.SenderKey || item.Granted < time.Now().Add(-time.Minute).Unix() || item.FailedAt != 0 || item.Failure != "" || item.Off != "" {
		t.Fatalf("the item request wrote: %+v for the pass %s", item, id.token.Jti)
	}
	item.Granted -= int64(ago / time.Second)
	writeRenewalItem(t, store, id.name, item)
	return id
}

// requestApproved runs `request` against the fake outside the rule (202), has the owner approve it, and runs the same
// request again, which gets the pass from that approval, signed as if granted ago; the stored grant time moves back as
// much. It returns the user the pass was kept for.
func requestApproved(t *testing.T, f *fakeIssuer, store fileStore, ago time.Duration, args ...string) identity {
	t.Helper()
	f.with(func() { f.grantAtOnce = false })
	request := append([]string{"request"}, args...)
	code, requestID, stderr := runMain(request...)
	if code != 1 || !strings.HasPrefix(requestID, "req-") {
		t.Fatalf("request %v exit %d: %q %s", args, code, requestID, stderr)
	}
	if code, _, stderr := runMain("approve", strings.TrimSpace(requestID)); code != 0 {
		t.Fatalf("approve %s exit %d: %s", requestID, code, stderr)
	}
	f.with(func() { f.issuedAgo = ago })
	code, stdout, stderr := runMain(request...)
	f.with(func() { f.issuedAgo = 0 })
	if code != 0 || !strings.HasPrefix(stdout, "pass of ") {
		t.Fatalf("request %v after the approval exit %d: %q %s", args, code, stdout, stderr)
	}
	id, err := loadIdentity(store, "")
	if err != nil {
		t.Fatal(err)
	}
	item, found := readRenewalItem(t, store, id.name)
	if !found {
		t.Fatalf("request kept the pass of %s without the item renewal:%s", id.name, id.name)
	}
	item.Granted -= int64(ago / time.Second)
	writeRenewalItem(t, store, id.name, item)
	return id
}

// halfLifeText is when the CLI renews the pass the item describes, as status prints it.
func halfLifeText(item renewalItem, exp float64) string {
	return passExpiry(float64(item.Granted + (int64(exp)-item.Granted)/2))
}

func issuerCalls(f *fakeIssuer) []string {
	var calls []string
	f.with(func() { calls = slices.Clone(f.calls) })
	return calls
}

func passRequests(f *fakeIssuer) []contractPass {
	var passes []contractPass
	f.with(func() { passes = slices.Clone(f.passes) })
	return passes
}

// downIssuerURL is a loopback URL where nothing listens: the issuer cannot be reached.
func downIssuerURL(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + listener.Addr().String()
	_ = listener.Close()
	return url
}

// refusal is what this system says when a dial to the port of downIssuerURL's URL is refused, as a failed renewal
// repeats it: "connect: connection refused" on Unix, Windows's own sentence after "connectex:" (in the language of
// the system).
func refusal(t *testing.T, downURL string) string {
	t.Helper()
	_, err := net.Dial("tcp", strings.TrimPrefix(downURL, "http://"))
	var dialErr *net.OpError
	if !errors.As(err, &dialErr) || dialErr.Err == nil {
		t.Fatalf("a dial to %s, where nothing listens: %v", downURL, err)
	}
	return dialErr.Err.Error()
}

// itemFile is the content of the store item's file, to show that a command did not write it.
func itemFile(t *testing.T, store fileStore, account string) string {
	t.Helper()
	path, err := store.path(account)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// fakeDevice is a device of the test's own: its record on the fake gateway names a fake relay of its own; it opens
// every order sealed to it, keeps the pass the order carried, and answers "accepted", signed by its node key. It
// checks nothing on the order: the device's checks are the contract suite's (contract/).
type fakeDevice struct {
	nodeKey   ed25519.PrivateKey
	transport keys.Transport

	mu       sync.Mutex
	conn     *nostr.Conn
	passes   []string // the pass of every order, in the order they came
	problems []string
}

func newFakeDevice(t *testing.T, f *fakeIssuer, name string) *fakeDevice {
	t.Helper()
	return newFakeDeviceAt(t, f, name, time.Now())
}

// newFakeDeviceAt is newFakeDevice whose device record was published at: an old one makes the device look offline.
func newFakeDeviceAt(t *testing.T, f *fakeIssuer, name string, at time.Time) *fakeDevice {
	t.Helper()
	relay := fakes.NewRelay()
	t.Cleanup(relay.Stop)
	_, nodeKey, _ := ed25519.GenerateKey(rand.Reader)
	transport, err := keys.Derive(nodeKey.Seed())
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDevice{nodeKey: nodeKey, transport: transport}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := nostr.Dial(ctx, relay.URL(), nostr.Handlers{Event: func(_ string, e nostr.Event) { go d.answer(e) }}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.conn = conn
	d.mu.Unlock()
	filter := map[string]any{"kinds": []int{nostr.OrderKind}, "#p": []string{nostr.PubKeyHex(transport.Nostr)}, "limit": 0}
	if err := conn.Subscribe(ctx, "orders", filter); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Close)
	f.publishAt(nodeKey, records.DeviceEntries(transport, []string{relay.URL()}, "v-test"), at)
	f.with(func() { f.devices[name] = d.key() })
	return d
}

func (d *fakeDevice) key() string { return wire.B64(d.nodeKey.Public().(ed25519.PublicKey)) }

func (d *fakeDevice) answer(e nostr.Event) {
	problem := func(what string, err error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.problems = append(d.problems, what+": "+err.Error())
	}
	sealed, err := base64.StdEncoding.DecodeString(e.Content)
	if err != nil {
		problem("the order event's content", err)
		return
	}
	plain, err := envelope.Open(d.transport.X25519, sealed)
	if err != nil {
		problem("open the order", err)
		return
	}
	var message wire.OrderMessage
	var order wire.Order
	var token wire.Token
	if err := json.Unmarshal(plain, &message); err != nil {
		problem("the order message", err)
		return
	}
	if err := wire.Peek(message.Order, &order); err != nil {
		problem("the order", err)
		return
	}
	if err := wire.Peek(message.Token, &token); err != nil {
		problem("the pass", err)
		return
	}
	replyRaw, err := wire.Unb64(order.ReplyX25519)
	if err != nil {
		problem("reply_x25519", err)
		return
	}
	reply, err := ecdh.X25519().NewPublicKey(replyRaw)
	if err != nil {
		problem("reply_x25519", err)
		return
	}
	// info prints the output and a newline, exec the output as it is: both print "ran with pass <jti>\n".
	answer := wire.Answer{V: wire.Version, Typ: "answer", OrderID: order.OrderID, Host: order.Host, Decision: "accepted",
		Sender: &token.Sub, Output: "ran with pass " + token.Jti}
	if order.Kind == "exec" {
		zero := 0
		answer.ExitCode, answer.Output = &zero, answer.Output+"\n"
	}
	blob, err := wire.Sign(d.nodeKey, answer)
	if err != nil {
		problem("sign the answer", err)
		return
	}
	sealedAnswer, err := envelope.Seal(reply, []byte(blob))
	if err != nil {
		problem("seal the answer", err)
		return
	}
	event := nostr.Event{CreatedAt: time.Now().Unix(), Kind: nostr.AnswerKind, Tags: [][]string{{"p", e.PubKey}, {"e", e.ID}},
		Content: base64.StdEncoding.EncodeToString(sealedAnswer)}
	if err := event.Sign(d.transport.Nostr); err != nil {
		problem("sign the answer event", err)
		return
	}
	d.mu.Lock()
	d.passes = append(d.passes, message.Token)
	conn := d.conn
	d.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := conn.Publish(ctx, event); err != nil {
		problem("publish the answer", err)
	}
}

// received is the pass of every order the device got so far.
func (d *fakeDevice) received(t *testing.T) []string {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.problems) > 0 {
		t.Fatalf("the fake device: %v", d.problems)
	}
	return slices.Clone(d.passes)
}

// holdRenewalLock takes the lock docs/issuer.md names, <config dir>/renewal.lock, as another device-access command renewing a
// pass would; the returned function lets it go.
func holdRenewalLock(t *testing.T) func() {
	t.Helper()
	path := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "device-access", "renewal.lock")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockFile(file); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() { once.Do(func() { _ = unlockFile(file); _ = file.Close() }) }
	t.Cleanup(release)
	return release
}

// (1) A pass past half its life is renewed with the same request on the same key; the new pass is stored and the
// order goes out with it; the old pass is not revoked; the default user stays.
func TestAPassPastHalfItsLifeIsRenewedAndTheOrderCarriesTheNewPass(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1", "--kinds", "info,exec", "--agent", "claude")
	if old.name != "anna_claude" || old.token.Exp > float64(time.Now().Add(11*time.Hour+time.Minute).Unix()) {
		t.Fatalf("the pass to renew: %s %+v", old.name, old.token)
	}
	code, stdout, stderr := runMain("exec", "jetson-1", "--", "uname -a")
	renewed, err := loadIdentity(store, "anna_claude")
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || renewed.token.Jti == old.token.Jti || stdout != "ran with pass "+renewed.token.Jti+"\n" ||
		!strings.Contains(stderr, "device-access: renewed the pass of anna_claude through the issuer; the new pass "+renewed.token.Jti+" is valid until "+passExpiry(renewed.token.Exp)) {
		t.Fatalf("exec exit %d: %q %s", code, stdout, stderr)
	}
	if got := device.received(t); len(got) == 0 || slices.ContainsFunc(got, func(pass string) bool { return pass != renewed.pass }) {
		t.Fatalf("the device got %d orders, not all with the new pass", len(got))
	}
	passes := passRequests(f)
	if len(passes) != 2 || passes[1].SenderKey != passes[0].SenderKey || !slices.Equal(passes[1].Devices, []string{"jetson-1"}) ||
		!slices.Equal(passes[1].Kinds, []string{"info", "exec"}) || passes[1].Days != 1 || passes[1].Agent == nil || *passes[1].Agent != "claude" || passes[1].Sub != nil {
		t.Fatalf("the bodies of POST /pass: %+v", passes)
	}
	if !renewed.key.Equal(old.key) || renewed.token.Exp < float64(time.Now().Add(day-time.Minute).Unix()) {
		t.Fatalf("the renewed pass: %+v", renewed.token)
	}
	item, _ := readRenewalItem(t, store, "anna_claude")
	if item.Jti != renewed.token.Jti || item.Granted < time.Now().Add(-time.Minute).Unix() || item.Agent != "claude" || item.Days != 1 ||
		!slices.Equal(item.Devices, []string{"jetson-1"}) || !slices.Equal(item.Kinds, []string{"info", "exec"}) || item.FailedAt != 0 || item.Off != "" {
		t.Fatalf("the item after the renewal: %+v", item)
	}
	if calls := issuerCalls(f); slices.Contains(calls, "POST /functions/v1/issuer/revoke") {
		t.Fatalf("the old pass was revoked: %v", calls)
	}
	if name, _, _ := store.Read(defaultSenderAccount); name != "anna_claude" {
		t.Fatalf("the default user is %q", name)
	}
	code, stdout, stderr = runMain("status")
	if want := "renews itself from " + halfLifeText(item, renewed.token.Exp) + " (half its life) with the same request to the issuer\n"; code != 0 || !strings.Contains(stdout, want) {
		t.Fatalf("status exit %d: %q %s, want the line %q", code, stdout, stderr, want)
	}
}

// (2) A pass with more than half its life left: no call to the issuer, no store write, nothing new on stderr.
func TestAFreshPassMakesNoCallToTheIssuer(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	id := requestGranted(t, f, store, 11*time.Hour, "jetson-1")
	calls := issuerCalls(f)
	itemBefore, passBefore := itemFile(t, store, "renewal:anna"), itemFile(t, store, senderAccount("anna"))
	for range 2 {
		if code, stdout, stderr := runMain("info", "jetson-1"); code != 0 || stdout != "ran with pass "+id.token.Jti+"\n" || stderr != "" {
			t.Fatalf("info exit %d: %q %q", code, stdout, stderr)
		}
	}
	if got := issuerCalls(f); !slices.Equal(got, calls) {
		t.Fatalf("the issuer was called: %v", got[len(calls):])
	}
	if itemFile(t, store, "renewal:anna") != itemBefore || itemFile(t, store, senderAccount("anna")) != passBefore {
		t.Fatal("a command with a fresh pass wrote the store")
	}
	if got := device.received(t); len(got) != 2 || got[0] != id.pass || got[1] != id.pass {
		t.Fatalf("the device got %d orders", len(got))
	}
	item, _ := readRenewalItem(t, store, "anna")
	if code, stdout, _ := runMain("status"); code != 0 || !strings.Contains(stdout, "renews itself from "+halfLifeText(item, id.token.Exp)+" (half its life)") {
		t.Fatalf("status exit %d: %q", code, stdout)
	}
}

// (3) The issuer cannot be reached and the pass is still valid: the order goes out with the old pass, one stderr line
// names the failure, and no command asks the issuer again within the hour; after it, the next one does.
func TestAnIssuerThatIsDownLeavesTheValidPassInUseAndIsAskedAgainOnlyAfterAnHour(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	down := downIssuerURL(t)
	refused := refusal(t, down)
	t.Setenv(issuerEnv, down)
	code, stdout, stderr := runMain("info", "jetson-1")
	if code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || strings.Count(stderr, "\n") != 1 ||
		!strings.Contains(stderr, "device-access: the pass of anna was not renewed (") || !strings.Contains(stderr, refused) ||
		!strings.Contains(stderr, "it stays valid until "+passExpiry(old.token.Exp)) {
		t.Fatalf("info with the issuer down: exit %d %q %q", code, stdout, stderr)
	}
	item, _ := readRenewalItem(t, store, "anna")
	if item.Jti != old.token.Jti || item.FailedAt < time.Now().Add(-time.Minute).Unix() || !strings.Contains(item.Failure, refused) || item.Off != "" {
		t.Fatalf("the item after the failed renewal: %+v", item)
	}
	if code, stdout, _ := runMain("status"); code != 0 || !strings.Contains(stdout, "; the last try, at "+passExpiry(float64(item.FailedAt))+", failed: ") ||
		!strings.Contains(stdout, "; the next try is after "+passExpiry(float64(item.FailedAt+3600))) {
		t.Fatalf("status after the failure: exit %d %q", code, stdout)
	}

	t.Setenv(issuerEnv, f.url) // the issuer is back, but within the hour nobody asks it
	calls, itemBefore := issuerCalls(f), itemFile(t, store, "renewal:anna")
	if code, stdout, stderr := runMain("exec", "jetson-1", "--", "true"); code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || stderr != "" {
		t.Fatalf("exec within the hour: exit %d %q %q", code, stdout, stderr)
	}
	if got := issuerCalls(f); !slices.Equal(got, calls) || itemFile(t, store, "renewal:anna") != itemBefore {
		t.Fatalf("within the hour after a failure the issuer was asked (%v) or the item written", got[len(calls):])
	}
	if got := device.received(t); len(got) != 2 || got[1] != old.pass {
		t.Fatalf("the device got %d orders", len(got))
	}

	item.FailedAt -= 3601 // the hour has passed
	writeRenewalItem(t, store, "anna", item)
	code, stdout, stderr = runMain("info", "jetson-1")
	renewed, _ := loadIdentity(store, "anna")
	if code != 0 || renewed.token.Jti == old.token.Jti || stdout != "ran with pass "+renewed.token.Jti+"\n" || !strings.Contains(stderr, "renewed the pass of anna") {
		t.Fatalf("info an hour later: exit %d %q %q", code, stdout, stderr)
	}
	if item, _ := readRenewalItem(t, store, "anna"); item.FailedAt != 0 || item.Failure != "" {
		t.Fatalf("the failure outlived the renewal: %+v", item)
	}
}

// (4) The issuer cannot be reached and the pass has run out: an error that names the failure and the commands that
// fix it, and no order goes out. A run-out pass is tried on every command: once the issuer is back, the next works.
func TestARunOutPassWhoseRenewalFailsStopsWithTheFailureAndTheFix(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 25*time.Hour, "jetson-1")
	down := downIssuerURL(t)
	refused := refusal(t, down)
	t.Setenv(issuerEnv, down)
	for _, args := range [][]string{{"info", "jetson-1"}, {"exec", "jetson-1", "--", "true"}} {
		code, stdout, stderr := runMain(args...)
		wantCode := map[string]int{"info": 1, "exec": 255}[args[0]]
		if code != wantCode || stdout != "" || !strings.Contains(stderr, "device-access: the pass of anna ran out at "+passExpiry(old.token.Exp)+" and was not renewed: ") ||
			!strings.Contains(stderr, refused) || !strings.Contains(stderr, "run device-access login if the issuer session is gone, then device-access request jetson-1 --kinds info --days 1\n") {
			t.Fatalf("%v with a run-out pass and the issuer down: exit %d %q %q", args, code, stdout, stderr)
		}
	}
	if got := device.received(t); len(got) != 0 {
		t.Fatalf("an order went out with a run-out pass: %d", len(got))
	}
	t.Setenv(issuerEnv, f.url)
	code, stdout, stderr := runMain("info", "jetson-1")
	renewed, _ := loadIdentity(store, "anna")
	if code != 0 || renewed.token.Jti == old.token.Jti || stdout != "ran with pass "+renewed.token.Jti+"\n" || !strings.Contains(stderr, "renewed the pass of anna") {
		t.Fatalf("info once the issuer is back: exit %d %q %q", code, stdout, stderr)
	}
}

// (5) A renewal that comes back "waits for the owner's approval" turns automatic renewal off: every command says what
// to do, none asks the issuer again, so no second request is queued; a manual request granted at once turns it on.
func TestARenewalThatWaitsForApprovalTurnsRenewalOffWithoutASecondRequest(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	// A two-day pass granted 25 h ago: past half its life, valid for 23 h more. Then the owner narrows the rule, so
	// the same request is outside it.
	old := requestGranted(t, f, store, 25*time.Hour, "jetson-1", "--days", "2")
	f.with(func() { f.grantAtOnce = false })
	off := "device-access: the pass of anna does not renew itself: its renewal waits for the owner's approval (request req-1): " +
		"ask the owner to run device-access approve req-1, then run device-access request jetson-1 --kinds info --days 2\n"
	for i := range 2 {
		code, stdout, stderr := runMain("info", "jetson-1")
		if code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || stderr != off {
			t.Fatalf("info %d after the renewal waits: exit %d %q %q", i, code, stdout, stderr)
		}
	}
	var pending int
	f.with(func() { pending = len(f.pendingReqs) })
	if passes := passRequests(f); len(passes) != 2 || pending != 1 {
		t.Fatalf("POST /pass %d times, %d requests queued", len(passes), pending)
	}
	if got := device.received(t); len(got) != 2 || got[0] != old.pass || got[1] != old.pass {
		t.Fatalf("the device got %d orders", len(got))
	}
	if code, stdout, _ := runMain("status"); code != 0 || !strings.Contains(stdout, "\ndoes not renew itself: its renewal waits for the owner's approval (request req-1)") {
		t.Fatalf("status with renewal off: exit %d %q", code, stdout)
	}

	// A manual request granted at once turns renewal on again; when that pass, run out, meets the narrowed rule, the
	// command stops and says what to do.
	requestGranted(t, f, store, 49*time.Hour, "jetson-1", "--days", "2") // ran out an hour ago
	f.with(func() { f.grantAtOnce = false })
	offAgain := "the pass of anna ran out at "
	for i := range 2 {
		code, _, stderr := runMain("info", "jetson-1")
		if code != 1 || !strings.Contains(stderr, offAgain) || !strings.Contains(stderr, " and does not renew itself: its renewal waits for the owner's approval (request req-2): ask the owner to run device-access approve req-2, then run device-access request jetson-1 --kinds info --days 2\n") {
			t.Fatalf("info %d with a run-out pass whose renewal waits: exit %d %q", i, code, stderr)
		}
	}
	f.with(func() { pending = len(f.pendingReqs) })
	if passes := passRequests(f); len(passes) != 4 || pending != 2 {
		t.Fatalf("POST /pass %d times, %d requests queued", len(passes), pending)
	}
}

// (6) Two commands at once with a pass past half its life send one request to the issuer: the second waits for the
// lock, looks again and takes the pass the first one stored.
func TestTwoCommandsAtHalfLifeAskTheIssuerOnce(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	release := holdRenewalLock(t) // both commands look, find the pass due, and wait for the lock
	type result struct {
		code           int
		stdout, stderr string
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			code, stdout, stderr := runMain("info", "jetson-1")
			results <- result{code, stdout, stderr}
		}()
	}
	time.Sleep(time.Second)
	release()
	renewedLines := 0
	for range 2 {
		r := <-results
		if r.code != 0 {
			t.Fatalf("info exit %d: %q %q", r.code, r.stdout, r.stderr)
		}
		renewedLines += strings.Count(r.stderr, "renewed the pass of anna")
	}
	renewed, _ := loadIdentity(store, "anna")
	if passes := passRequests(f); len(passes) != 2 || renewedLines != 1 || renewed.token.Jti == old.token.Jti {
		t.Fatalf("POST /pass %d times, %d renewal lines", len(passes), renewedLines)
	}
	if got := device.received(t); len(got) != 2 || got[0] != renewed.pass || got[1] != renewed.pass {
		t.Fatalf("the device got %d orders, not both with the renewed pass", len(got))
	}
}

// (6c) Two commands at once with a run-out pass and a failing issuer try once: the second, after the lock, finds the
// first one's failure and stops with it instead of asking again.
func TestTwoCommandsWithARunOutPassTryTheFailingIssuerOnce(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	requestGranted(t, f, store, 25*time.Hour, "jetson-1")
	f.with(func() { f.passStatus = http.StatusServiceUnavailable })
	release := holdRenewalLock(t)
	results := make(chan string, 2)
	for range 2 {
		go func() {
			code, _, stderr := runMain("info", "jetson-1")
			if code != 1 {
				stderr = "exit code " + strconv.Itoa(code) + ": " + stderr
			}
			results <- stderr
		}()
	}
	time.Sleep(time.Second)
	release()
	for range 2 {
		if stderr := <-results; !strings.Contains(stderr, "ran out at ") || !strings.Contains(stderr, "the issuer answered 503 to POST /pass: the function is not available") {
			t.Fatalf("info with a run-out pass and the issuer failing: %q", stderr)
		}
	}
	if passes := passRequests(f); len(passes) != 2 {
		t.Fatalf("POST /pass %d times, want the request and one renewal", len(passes))
	}
}

// (6d) A manual request takes the renewal lock before it asks the issuer, so that its two writes never interleave
// with a renewal's, and a lock it cannot take costs no pass: it waits while the lock is held, then asks and stores.
func TestARequestTakesTheRenewalLockBeforeItAsks(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.grantAtOnce, f.devices["jetson-1"] = true, randomKey() })
	release := holdRenewalLock(t)
	done := make(chan string, 1)
	go func() {
		code, stdout, stderr := runMain("request", "jetson-1")
		done <- fmt.Sprintf("exit %d: %q %q", code, stdout, stderr)
	}()
	time.Sleep(time.Second)
	if passes := passRequests(f); len(passes) != 0 {
		t.Fatal("request asked the issuer while another command held the renewal lock")
	}
	if _, found := readRenewalItem(t, store, "anna"); found {
		t.Fatal("request wrote the item while another command held the renewal lock")
	}
	if _, found, _ := store.Read(senderAccount("anna")); found {
		t.Fatal("request stored the pass while another command held the renewal lock")
	}
	release()
	if result := <-done; !strings.HasPrefix(result, "exit 0: \"pass of anna: jti ") {
		t.Fatalf("request %s", result)
	}
	id, err := loadIdentity(store, "anna")
	if item, found := readRenewalItem(t, store, "anna"); err != nil || !found || item.Jti != id.token.Jti {
		t.Fatalf("after the lock: the pass %v, the item %+v", err, item)
	}
}

// (6b) A command that cannot get the lock within a few seconds goes on with its still-valid pass and asks nothing.
func TestACommandThatCannotTakeTheLockGoesOnWithTheValidPass(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	holdRenewalLock(t)
	calls := issuerCalls(f)
	started := time.Now()
	code, stdout, stderr := runMain("info", "jetson-1")
	// It waited for the lock (so it found the pass due) and gave up after about 5 s.
	if took := time.Since(started); code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || stderr != "" || took < 5*time.Second || took > 20*time.Second {
		t.Fatalf("info with the lock held: exit %d %q %q after %v", code, stdout, stderr, took)
	}
	if got := issuerCalls(f); !slices.Equal(got, calls) {
		t.Fatalf("the issuer was asked: %v", got[len(calls):])
	}
}

// (7) A bundle the owner's local `pass` printed is never renewed and prints nothing new: kept with `use`, in
// DEVICE_ACCESS_BUNDLE, and kept with `use` over a pass that `request` got and that is due.
func TestABundleFromTheOwnersPassIsNeverRenewed(t *testing.T) {
	f, store := newIssuerTest(t)
	device := newFakeDevice(t, f, "jetson-1")
	t.Setenv(issuerEnv, "")
	if code, _, stderr := runMain("init"); code != 0 {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	if err := openKnownDevicesForTest(t).pin("jetson-1", device.key()); err != nil {
		t.Fatal(err)
	}
	code, bundle, stderr := runMain("pass", "alice", "--devices", "jetson-1", "--kinds", "info", "--days", "1")
	if code != 0 {
		t.Fatalf("pass exit %d: %s", code, stderr)
	}
	local, err := identityFromBundle(bundle, "stdout")
	if err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runMain("use", strings.TrimSpace(bundle)); code != 0 {
		t.Fatalf("use exit %d: %s", code, stderr)
	}
	if code, stdout, stderr := runMain("info", "jetson-1"); code != 0 || stdout != "ran with pass "+local.token.Jti+"\n" || stderr != "" {
		t.Fatalf("info with a kept bundle: exit %d %q %q", code, stdout, stderr)
	}
	if code, stdout, _ := runMain("status"); code != 0 || strings.Contains(stdout, "renew") {
		t.Fatalf("status of a kept bundle: exit %d %q", code, stdout)
	}
	if _, found := readRenewalItem(t, store, "alice"); found {
		t.Fatal("use wrote a renewal item")
	}

	// Issuer mode: a pass of anna that request got and that is due; a bundle in the environment or kept with `use`
	// over it is not renewed.
	t.Setenv(issuerEnv, f.url)
	f.loggedIn(t, store)
	requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	code, ownerBundle, stderr := runMain("pass", "anna", "--devices", "jetson-1", "--kinds", "info")
	if code != 0 {
		t.Fatalf("pass in issuer mode exit %d: %s", code, stderr)
	}
	byOwner, err := identityFromBundle(ownerBundle, "stdout")
	if err != nil {
		t.Fatal(err)
	}
	calls := issuerCalls(f)
	t.Setenv(bundleEnv, strings.TrimSpace(ownerBundle))
	if code, stdout, stderr := runMain("info", "jetson-1"); code != 0 || stdout != "ran with pass "+byOwner.token.Jti+"\n" || stderr != "" {
		t.Fatalf("info with %s: exit %d %q %q", bundleEnv, code, stdout, stderr)
	}
	t.Setenv(bundleEnv, "")
	if code, _, stderr := runMain("use", strings.TrimSpace(ownerBundle)); code != 0 {
		t.Fatalf("use exit %d: %s", code, stderr)
	}
	if code, stdout, stderr := runMain("info", "jetson-1"); code != 0 || stdout != "ran with pass "+byOwner.token.Jti+"\n" || stderr != "" {
		t.Fatalf("info with a bundle kept over a requested pass: exit %d %q %q", code, stdout, stderr)
	}
	if code, stdout, _ := runMain("status"); code != 0 || strings.Contains(stdout, "renew") {
		t.Fatalf("status of a bundle kept over a requested pass: exit %d %q", code, stdout)
	}
	// status asks GET /me for its membership line; nothing else reached the issuer.
	if got := slices.DeleteFunc(issuerCalls(f), func(call string) bool { return call == "GET /functions/v1/issuer/me" }); !slices.Equal(got, calls) {
		t.Fatalf("a bundle was renewed: %v", got[len(calls):])
	}
}

// (8) The store a renewal leaves is what a v0.3.0 CLI reads: `sender:<name>` is still `<seed>:<pass>` (v0.3.0
// loadIdentity cuts at the first ":"), `default-sender` stays, and the only new items are renewal:<name> and
// issuer-passes (both passes, for logout), in the Keychain's alphabet.
func TestTheStoreARenewalLeavesIsTheOneV030Reads(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	requestGranted(t, f, store, 13*time.Hour, "jetson-1", "--agent", "claude")
	if code, _, stderr := runMain("info", "jetson-1"); code != 0 || !strings.Contains(stderr, "renewed the pass") {
		t.Fatalf("info exit %d: %s", code, stderr)
	}
	stored, _, _ := store.Read(senderAccount("anna_claude"))
	seed, pass, _ := strings.Cut(stored, ":") // v0.3.0 cli/user.go loadIdentity
	renewed, err := identityFrom("anna_claude", seed, pass, "the store")
	item, _ := readRenewalItem(t, store, "anna_claude")
	if err != nil || renewed.token.Jti != item.Jti {
		t.Fatalf("sender:anna_claude as v0.3.0 reads it: %v (item %+v)", err, item)
	}
	if name, _, _ := store.Read(defaultSenderAccount); name != "anna_claude" {
		t.Fatalf("default-sender is %q", name)
	}
	entries, err := os.ReadDir(store.dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, entry := range entries {
		files = append(files, entry.Name())
	}
	if want := []string{"default-sender", "issuer-passes", "issuer-session", "renewal_anna_claude", "request-key_claude", "sender_anna_claude"}; !slices.Equal(files, want) {
		t.Fatalf("the store holds %v, want %v", files, want)
	}
	for _, account := range []string{"renewal:anna_claude", "issuer-passes"} {
		if value, _, _ := store.Read(account); !safeText.MatchString(value) {
			t.Fatalf("%s has characters the Keychain store refuses: %q", account, value)
		}
	}
	held, err := readJSON[map[string]issuedPass](store, issuerPassesAccount)
	if err != nil || len(held) != 2 || held[renewed.token.Jti] != (issuedPass{Exp: int64(renewed.token.Exp), Sub: "anna_claude"}) {
		t.Fatalf("issuer-passes after a renewal holds %+v (%v), want the old pass and %s", held, err, renewed.token.Jti)
	}
}

// (8b) A store left half-written keeps renewing: the item of a new pass beside the old pass in sender:<name> (a crash
// or a failed write between the two, or a v0.3.0 `request` that stored a pass of the same key over a newer item). The
// item belongs to the key, not to one jti, so a run-out pass under it is renewed before the order, not sent as it is.
func TestAHalfWrittenStoreStillRenews(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 25*time.Hour, "jetson-1") // ran out an hour ago
	item, _ := readRenewalItem(t, store, "anna")
	item.Jti, item.Granted = strings.Repeat("a", 32), time.Now().Unix() // the item of a pass that was never stored
	writeRenewalItem(t, store, "anna", item)
	code, stdout, stderr := runMain("info", "jetson-1")
	renewed, _ := loadIdentity(store, "anna")
	if code != 0 || renewed.token.Jti == old.token.Jti || stdout != "ran with pass "+renewed.token.Jti+"\n" || !strings.Contains(stderr, "renewed the pass of anna") {
		t.Fatalf("info with a half-written store: exit %d %q %q", code, stdout, stderr)
	}
}

// (8c) A pass kept with `use` while a renewal waits for the issuer stays: `use` takes no lock, so the renewal reads
// sender:<name> again before it writes, and leaves a pass that changed meanwhile.
func TestAPassKeptWithUseDuringARenewalIsNotOverwritten(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	code, ownerBundle, stderr := runMain("pass", "anna", "--devices", "jetson-1", "--kinds", "info")
	if code != 0 {
		t.Fatalf("pass exit %d: %s", code, stderr)
	}
	byOwner, err := identityFromBundle(ownerBundle, "stdout")
	if err != nil {
		t.Fatal(err)
	}
	f.with(func() {
		f.duringPass = func() {
			if code, _, stderr := runMain("use", strings.TrimSpace(ownerBundle)); code != 0 {
				t.Errorf("use while the renewal waits: exit %d %s", code, stderr)
			}
		}
	})
	code, stdout, stderr := runMain("info", "jetson-1")
	if code != 0 || stdout != "ran with pass "+byOwner.token.Jti+"\n" || strings.Contains(stderr, "renewed") {
		t.Fatalf("info: exit %d %q %q", code, stdout, stderr)
	}
	if kept, err := loadIdentity(store, "anna"); err != nil || kept.token.Jti != byOwner.token.Jti {
		t.Fatalf("the renewal wrote over the pass kept with use: %v", err)
	}
	if passes := passRequests(f); len(passes) != 3 || len(device.received(t)) != 1 {
		t.Fatalf("POST /pass %d times", len(passes))
	}
}

// (9) The issuer renews the pass under another name (the owner renamed the rule): the CLI does not keep a pass for a
// user other than the one it renews, turns renewal off for this pass and says how to take the new name.
func TestARenewalUnderAnotherNameTurnsRenewalOff(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	f.with(func() { f.renamedSub = "ann" })
	want := "device-access: the pass of anna does not renew itself: the issuer renewed it as the pass of ann (the owner renamed your rule): " +
		"run device-access request jetson-1 --kinds info --days 1 to keep that one\n"
	for i := range 2 {
		if code, stdout, stderr := runMain("info", "jetson-1"); code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || stderr != want {
			t.Fatalf("info %d: exit %d %q %q", i, code, stdout, stderr)
		}
	}
	if passes := passRequests(f); len(passes) != 2 {
		t.Fatalf("POST /pass %d times", len(passes))
	}
	if _, found, _ := store.Read(senderAccount("ann")); found {
		t.Fatal("the pass of ann was kept")
	}
}

// (10) An issuer that says how it granted the pass: "rule" renews at half its life, as an answer without "via" does,
// and the item keeps the word.
func TestAPassTheIssuerGrantedByRuleRenewsAtHalfLife(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.sendVia = true })
	newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	if item, _ := readRenewalItem(t, store, "anna"); item.Via != "rule" {
		t.Fatalf("the item request wrote: %+v", item)
	}
	code, stdout, stderr := runMain("info", "jetson-1")
	renewed, _ := loadIdentity(store, "anna")
	if code != 0 || renewed.token.Jti == old.token.Jti || stdout != "ran with pass "+renewed.token.Jti+"\n" || !strings.Contains(stderr, "renewed the pass of anna") {
		t.Fatalf("info at half-life: exit %d %q %q", code, stdout, stderr)
	}
	if passes := passRequests(f); len(passes) != 2 || passes[1].SenderKey != passes[0].SenderKey {
		t.Fatalf("POST /pass %d times: %+v", len(passes), passes)
	}
	if item, _ := readRenewalItem(t, store, "anna"); item.Jti != renewed.token.Jti || item.Via != "rule" || item.Off != "" || item.FailedAt != 0 {
		t.Fatalf("the item after the renewal: %+v", item)
	}
}

// (11) A pass the issuer says it granted from the owner's approval is kept and used, and never renews itself: no
// command asks the issuer for it, so no request is queued for the owner. info and exec say nothing about it while it
// is valid, status says why, and once it has run out the command stops and names the request to run.
func TestAPassGrantedFromAnApprovalIsUsedAndNeverAsksTheIssuer(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.sendVia = true })
	device := newFakeDevice(t, f, "jetson-1")
	// A two-day pass granted 25 h ago: past half its life, valid for 23 h more.
	old := requestApproved(t, f, store, 25*time.Hour, "jetson-1", "--days", "2")
	off := "it came from the owner's approval, so the issuer will not grant it again by rule: when it runs out, run " +
		"device-access request jetson-1 --kinds info --days 2 again, or ask the owner for a rule that covers it"
	if item, _ := readRenewalItem(t, store, "anna"); item.Jti != old.token.Jti || item.Via != "approval" || item.Off != off || item.FailedAt != 0 {
		t.Fatalf("the item request wrote: %+v", item)
	}
	calls, itemBefore := issuerCalls(f), itemFile(t, store, "renewal:anna")
	for _, args := range [][]string{{"info", "jetson-1"}, {"exec", "jetson-1", "--", "true"}, {"info", "jetson-1"}} {
		if code, stdout, stderr := runMain(args...); code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || stderr != "" {
			t.Fatalf("%v with a valid pass from an approval: exit %d %q %q", args, code, stdout, stderr)
		}
	}
	var pending int
	f.with(func() { pending = len(f.pendingReqs) })
	if got := issuerCalls(f); !slices.Equal(got, calls) || pending != 0 {
		t.Fatalf("the issuer was asked %v, %d requests queued", got[len(calls):], pending)
	}
	if itemFile(t, store, "renewal:anna") != itemBefore {
		t.Fatal("a command wrote the item of a pass that does not renew itself")
	}
	if got := device.received(t); len(got) != 3 || slices.ContainsFunc(got, func(pass string) bool { return pass != old.pass }) {
		t.Fatalf("the device got %d orders, not all with the pass from the approval", len(got))
	}
	if code, stdout, _ := runMain("status"); code != 0 || !strings.Contains(stdout, "\ndoes not renew itself: "+off+"\n") {
		t.Fatalf("status of a pass from an approval: exit %d %q", code, stdout)
	}

	// The same request approved again and granted as if 49 h ago: the two-day pass ran out an hour ago.
	ranOut := requestApproved(t, f, store, 49*time.Hour, "jetson-1", "--days", "2")
	calls = issuerCalls(f)
	for _, args := range [][]string{{"info", "jetson-1"}, {"exec", "jetson-1", "--", "true"}} {
		code, stdout, stderr := runMain(args...)
		wantCode := map[string]int{"info": 1, "exec": 255}[args[0]]
		want := "device-access: the pass of anna ran out at " + passExpiry(ranOut.token.Exp) + " and does not renew itself: " + off + "\n"
		if code != wantCode || stdout != "" || stderr != want {
			t.Fatalf("%v with a run-out pass from an approval: exit %d %q %q", args, code, stdout, stderr)
		}
	}
	f.with(func() { pending = len(f.pendingReqs) })
	if got := issuerCalls(f); !slices.Equal(got, calls) || pending != 0 {
		t.Fatalf("the issuer was asked %v, %d requests queued", got[len(calls):], pending)
	}
	if got := device.received(t); len(got) != 3 {
		t.Fatalf("an order went out with a run-out pass: %d orders", len(got))
	}
}

// (12) A via this CLI does not know (an issuer newer than the CLI) is not taken for a rule: renewal is off from the
// start, and every info and exec says so, with the issuer's word quoted.
func TestAViaThisCLIDoesNotKnowTurnsRenewalOffFromTheStart(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.sendVia, f.otherVia, f.grantAtOnce, f.issuedAgo = true, "later\x1b[2J", true, 13*time.Hour })
	newFakeDevice(t, f, "jetson-1")
	if code, stdout, stderr := runMain("request", "jetson-1"); code != 0 || !strings.HasPrefix(stdout, "pass of anna") {
		t.Fatalf("request exit %d: %q %s", code, stdout, stderr)
	}
	f.with(func() { f.issuedAgo = 0 })
	old, err := loadIdentity(store, "anna")
	if err != nil {
		t.Fatal(err)
	}
	calls := issuerCalls(f)
	want := `device-access: the pass of anna does not renew itself: the issuer granted it via "later\x1b[2J", which this ` +
		"device-access does not know: when it runs out, run device-access request jetson-1 --kinds info --days 1 again\n"
	for range 2 {
		if code, stdout, stderr := runMain("info", "jetson-1"); code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || stderr != want {
			t.Fatalf("info: exit %d %q %q", code, stdout, stderr)
		}
	}
	if got := issuerCalls(f); !slices.Equal(got, calls) {
		t.Fatalf("the issuer was asked: %v", got[len(calls):])
	}
}
