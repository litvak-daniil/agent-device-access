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
	"github.com/litvak-daniil/agent-device-access/internal/filelock"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/nostr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// renewalItem is read strictly, so a renamed or added field of the item fails here.
type renewalItem struct {
	Jti       string   `json:"jti"`
	SenderKey string   `json:"sender_key"`
	Devices   []string `json:"devices"`
	Kinds     []string `json:"kinds"`
	Days      int      `json:"days"`
	Agent     string   `json:"agent,omitempty"`
	Granted   int64    `json:"granted"`
	FailedAt  int64    `json:"failed_at,omitempty"`
	Failure   string   `json:"failure,omitempty"`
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

// requestGranted backdates the pass and its stored grant time by ago, as if granted then.
func requestGranted(t *testing.T, f *fakeIssuer, store fileStore, ago time.Duration, args ...string) identity {
	t.Helper()
	f.with(func() {
		f.grantAtOnce, f.issuedAgo = true, ago
		if f.rule == nil {
			f.rule = everyDevice()
		}
	})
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
	if item.Jti != id.token.Jti || item.SenderKey != id.token.SenderKey || item.Granted < time.Now().Add(-time.Minute).Unix() || item.FailedAt != 0 || item.Failure != "" {
		t.Fatalf("the item request wrote: %+v for the pass %s", item, id.token.Jti)
	}
	item.Granted -= int64(ago / time.Second)
	writeRenewalItem(t, store, id.name, item)
	return id
}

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

// The text is the system's: "connect: connection refused" on Unix, a localized sentence after "connectex:" on Windows.
func refusal(t *testing.T, downURL string) string {
	t.Helper()
	_, err := net.Dial("tcp", strings.TrimPrefix(downURL, "http://"))
	var dialErr *net.OpError
	if !errors.As(err, &dialErr) || dialErr.Err == nil {
		t.Fatalf("a dial to %s, where nothing listens: %v", downURL, err)
	}
	return dialErr.Err.Error()
}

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

// fakeDevice checks nothing on the order: the device's checks are the contract suite's (contract/).
type fakeDevice struct {
	nodeKey   ed25519.PrivateKey
	transport keys.Transport

	mu       sync.Mutex
	conn     *nostr.Conn
	passes   []string
	problems []string
}

func newFakeDevice(t *testing.T, f *fakeIssuer, name string) *fakeDevice {
	t.Helper()
	return newFakeDeviceAt(t, f, name, time.Now())
}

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

func (d *fakeDevice) received(t *testing.T) []string {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.problems) > 0 {
		t.Fatalf("the fake device: %v", d.problems)
	}
	return slices.Clone(d.passes)
}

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
	if err := filelock.Lock(file); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() { once.Do(func() { _ = filelock.Unlock(file); _ = file.Close() }) }
	t.Cleanup(release)
	return release
}

func renewedLine(name, why string) string {
	return "device-access: got a pass of " + name + " by your rule through the issuer (" + why + "): "
}

const pastHalfLife = "the old one was past half its life"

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
		!strings.Contains(stderr, renewedLine("anna_claude", pastHalfLife)+"devices jetson-1, kinds info,exec, valid until "+passExpiry(renewed.token.Exp)) {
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
		!slices.Equal(item.Devices, []string{"jetson-1"}) || !slices.Equal(item.Kinds, []string{"info", "exec"}) || item.FailedAt != 0 {
		t.Fatalf("the item after the renewal: %+v", item)
	}
	if calls := issuerCalls(f); slices.Contains(calls, "POST /functions/v1/issuer/revoke") {
		t.Fatalf("the old pass was revoked: %v", calls)
	}
	if name, _, _ := store.Read(defaultSenderAccount); name != "anna_claude" {
		t.Fatalf("the default user is %q", name)
	}
	code, stdout, stderr = runMain("status")
	if want := "renews itself by your rule from " + halfLifeText(item, renewed.token.Exp) + " (half its life); before each info or exec it is checked with the issuer"; code != 0 || !strings.Contains(stdout, want) {
		t.Fatalf("status exit %d: %q %s, want the line %q", code, stdout, stderr, want)
	}
}

func TestAGoodPassIsCheckedWithTheIssuerAndNotRenewed(t *testing.T) {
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
	if got := issuerCalls(f); !slices.Equal(got[len(calls):], []string{"GET /functions/v1/issuer/me", "GET /functions/v1/issuer/me"}) {
		t.Fatalf("the issuer was called: %v", got[len(calls):])
	}
	if itemFile(t, store, "renewal:anna") != itemBefore || itemFile(t, store, senderAccount("anna")) != passBefore {
		t.Fatal("a command with a good pass wrote the store")
	}
	if got := device.received(t); len(got) != 2 || got[0] != id.pass || got[1] != id.pass {
		t.Fatalf("the device got %d orders", len(got))
	}
	item, _ := readRenewalItem(t, store, "anna")
	if code, stdout, _ := runMain("status"); code != 0 || !strings.Contains(stdout, "renews itself by your rule from "+halfLifeText(item, id.token.Exp)+" (half its life)") {
		t.Fatalf("status exit %d: %q", code, stdout)
	}
}

func TestAnIssuerThatIsDownLeavesTheValidPassInUse(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	down := downIssuerURL(t)
	refused := refusal(t, down)
	t.Setenv(issuerEnv, down)
	code, stdout, stderr := runMain("info", "jetson-1")
	if code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || strings.Count(stderr, "\n") != 1 ||
		!strings.Contains(stderr, "device-access: the pass of anna was not checked with the issuer (GET /me failed: ") || !strings.Contains(stderr, refused) ||
		!strings.Contains(stderr, "the order goes with it as it is, valid until "+passExpiry(old.token.Exp)) {
		t.Fatalf("info with the issuer down: exit %d %q %q", code, stdout, stderr)
	}
	t.Setenv(issuerEnv, f.url)
	code, stdout, stderr = runMain("info", "jetson-1")
	renewed, _ := loadIdentity(store, "anna")
	if code != 0 || renewed.token.Jti == old.token.Jti || stdout != "ran with pass "+renewed.token.Jti+"\n" || !strings.Contains(stderr, renewedLine("anna", pastHalfLife)) {
		t.Fatalf("info once the issuer is back: exit %d %q %q", code, stdout, stderr)
	}
	if got := device.received(t); len(got) != 2 || got[0] != old.pass || got[1] != renewed.pass {
		t.Fatalf("the device got %d orders", len(got))
	}
}

func TestARefusedRenewalOfAGoodPassIsAskedAgainOnlyAfterAnHour(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	f.with(func() { f.passStatus = http.StatusServiceUnavailable })
	code, stdout, stderr := runMain("info", "jetson-1")
	refused := "the issuer answered 503 to POST /pass: the function is not available"
	if code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || strings.Count(stderr, "\n") != 1 ||
		!strings.Contains(stderr, "device-access: the pass of anna was not renewed ("+refused+"); it stays valid until "+passExpiry(old.token.Exp)) {
		t.Fatalf("info with the renewal refused: exit %d %q %q", code, stdout, stderr)
	}
	item, _ := readRenewalItem(t, store, "anna")
	if item.Jti != old.token.Jti || item.FailedAt < time.Now().Add(-time.Minute).Unix() || item.Failure != refused {
		t.Fatalf("the item after the failed renewal: %+v", item)
	}
	if code, stdout, _ := runMain("status"); code != 0 || !strings.Contains(stdout, "; the last try, at "+passExpiry(float64(item.FailedAt))+", failed: ") ||
		!strings.Contains(stdout, "; the next try is after "+passExpiry(float64(item.FailedAt+3600))) {
		t.Fatalf("status after the failure: exit %d %q", code, stdout)
	}
	f.with(func() { f.passStatus = 0 })
	passes, itemBefore := len(passRequests(f)), itemFile(t, store, "renewal:anna")
	if code, stdout, stderr := runMain("exec", "jetson-1", "--", "true"); code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || stderr != "" {
		t.Fatalf("exec within the hour: exit %d %q %q", code, stdout, stderr)
	}
	if len(passRequests(f)) != passes || itemFile(t, store, "renewal:anna") != itemBefore {
		t.Fatal("within the hour after a failure a pass was asked for or the item written")
	}
	item.FailedAt -= 3601
	writeRenewalItem(t, store, "anna", item)
	code, stdout, stderr = runMain("info", "jetson-1")
	renewed, _ := loadIdentity(store, "anna")
	if code != 0 || renewed.token.Jti == old.token.Jti || stdout != "ran with pass "+renewed.token.Jti+"\n" || !strings.Contains(stderr, renewedLine("anna", pastHalfLife)) {
		t.Fatalf("info an hour later: exit %d %q %q", code, stdout, stderr)
	}
	if item, _ := readRenewalItem(t, store, "anna"); item.FailedAt != 0 || item.Failure != "" {
		t.Fatalf("the failure outlived the renewal: %+v", item)
	}
	if got := device.received(t); len(got) != 3 {
		t.Fatalf("the device got %d orders", len(got))
	}
}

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
		if code != wantCode || stdout != "" || !strings.Contains(stderr, "device-access: the pass of anna ran out at "+passExpiry(old.token.Exp)+", and no new one came: GET /me failed: ") ||
			!strings.Contains(stderr, refused) {
			t.Fatalf("%v with a run-out pass and the issuer down: exit %d %q %q", args, code, stdout, stderr)
		}
	}
	f.with(func() { f.passStatus = http.StatusServiceUnavailable })
	t.Setenv(issuerEnv, f.url)
	code, _, stderr := runMain("info", "jetson-1")
	if code != 1 || !strings.Contains(stderr, "the pass of anna cannot carry this order (it ran out at "+passExpiry(old.token.Exp)+"), and the issuer gave no new one: the issuer answered 503 to POST /pass") ||
		!strings.Contains(stderr, "; run device-access login if the issuer session is gone\n") {
		t.Fatalf("info with a run-out pass and the renewal refused: exit %d %q", code, stderr)
	}
	if got := device.received(t); len(got) != 0 {
		t.Fatalf("an order went out with a run-out pass: %d", len(got))
	}
	f.with(func() { f.passStatus = 0 })
	code, stdout, stderr := runMain("info", "jetson-1")
	renewed, _ := loadIdentity(store, "anna")
	if code != 0 || renewed.token.Jti == old.token.Jti || stdout != "ran with pass "+renewed.token.Jti+"\n" || !strings.Contains(stderr, renewedLine("anna", pastHalfLife)) {
		t.Fatalf("info once the issuer grants: exit %d %q %q", code, stdout, stderr)
	}
}

func TestARevokedPassIsReplacedByAPassByTheNarrowedRule(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	newFakeDevice(t, f, "pi-2")
	old := requestGranted(t, f, store, time.Hour, "jetson-1,pi-2", "--kinds", "info,exec", "--days", "3")
	f.with(func() {
		f.grantAtOnce = false
		f.rule = &ruleAnswer{Sub: "anna", Devices: []string{"jetson-1"}, Kinds: []string{"info"}, MaxDays: 1}
		f.granted[old.token.Jti].revoked = true
	})
	code, stdout, stderr := runMain("info", "jetson-1")
	fresh, _ := loadIdentity(store, "anna")
	if code != 0 || fresh.token.Jti == old.token.Jti || stdout != "ran with pass "+fresh.token.Jti+"\n" ||
		!strings.Contains(stderr, renewedLine("anna", "the issuer no longer lists it as live: it was revoked")+"devices jetson-1, kinds info, valid until ") {
		t.Fatalf("info after the rule was narrowed: exit %d %q %q", code, stdout, stderr)
	}
	passes := passRequests(f)
	last := passes[len(passes)-1]
	if !slices.Equal(last.Devices, []string{"jetson-1"}) || !slices.Equal(last.Kinds, []string{"info"}) || last.Days != 1 || last.SenderKey != passes[0].SenderKey {
		t.Fatalf("the pass asked by the narrowed rule: %+v", last)
	}
	if got := device.received(t); len(got) != 1 || got[0] != fresh.pass {
		t.Fatalf("the device got %d orders, not with the new pass", len(got))
	}
	f.with(func() { f.rule.Devices, f.granted[fresh.token.Jti].revoked = []string{"pi-2"}, true })
	code, _, stderr = runMain("exec", "jetson-1", "--", "true")
	if code != execFailed || !strings.Contains(stderr, "the pass of anna cannot carry this order (the issuer no longer lists it as live: it was revoked), and the issuer gave no new one: your rule now covers none of the devices jetson-1") {
		t.Fatalf("exec with a rule of other devices: exit %d %q", code, stderr)
	}
}

func TestAPassForAPairedAgainDeviceIsReplacedBeforeTheOrder(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	before := newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, time.Hour, "jetson-1")
	after := newFakeDevice(t, f, "jetson-1")
	code, stdout, stderr := runMain("info", "jetson-1")
	fresh, _ := loadIdentity(store, "anna")
	if code != 0 || fresh.token.Jti == old.token.Jti || stdout != "ran with pass "+fresh.token.Jti+"\n" || hostKey(fresh, "jetson-1") != after.key() ||
		!strings.Contains(stderr, renewedLine("anna", "jetson-1 was paired again: the issuer holds another node key for it")) {
		t.Fatalf("info after the device was paired again: exit %d %q %q", code, stdout, stderr)
	}
	if got := after.received(t); len(got) != 1 || got[0] != fresh.pass {
		t.Fatalf("the device that runs now got %d orders", len(got))
	}
	if got := before.received(t); len(got) != 0 {
		t.Fatalf("the old node key got %d orders", len(got))
	}
}

func TestTwoCommandsAtHalfLifeAskTheIssuerOnce(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	release := holdRenewalLock(t)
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
		renewedLines += strings.Count(r.stderr, renewedLine("anna", pastHalfLife))
	}
	renewed, _ := loadIdentity(store, "anna")
	if passes := passRequests(f); len(passes) != 2 || renewedLines != 1 || renewed.token.Jti == old.token.Jti {
		t.Fatalf("POST /pass %d times, %d renewal lines", len(passes), renewedLines)
	}
	if got := device.received(t); len(got) != 2 || got[0] != renewed.pass || got[1] != renewed.pass {
		t.Fatalf("the device got %d orders, not both with the renewed pass", len(got))
	}
}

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
		if stderr := <-results; !strings.Contains(stderr, "it ran out at ") || !strings.Contains(stderr, "the issuer answered 503 to POST /pass: the function is not available") {
			t.Fatalf("info with a run-out pass and the issuer failing: %q", stderr)
		}
	}
	if passes := passRequests(f); len(passes) != 2 {
		t.Fatalf("POST /pass %d times, want the request and one renewal", len(passes))
	}
}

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

func TestACommandThatCannotTakeTheLockGoesOnWithTheValidPass(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	holdRenewalLock(t)
	passes := len(passRequests(f))
	started := time.Now()
	code, stdout, stderr := runMain("info", "jetson-1")
	if took := time.Since(started); code != 0 || stdout != "ran with pass "+old.token.Jti+"\n" || stderr != "" || took < 5*time.Second || took > 20*time.Second {
		t.Fatalf("info with the lock held: exit %d %q %q after %v", code, stdout, stderr, took)
	}
	if len(passRequests(f)) != passes {
		t.Fatal("a pass was asked for without the lock")
	}
	if _, err := lockRenewal(100 * time.Millisecond); err == nil || !strings.Contains(err.Error(), "for 100ms: run this command again once that one is done") {
		t.Fatalf("the lock-busy error: %v", err)
	}
}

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
	if got := slices.DeleteFunc(issuerCalls(f), func(call string) bool { return call == "GET /functions/v1/issuer/me" }); !slices.Equal(got, calls) {
		t.Fatalf("a bundle was renewed: %v", got[len(calls):])
	}
}

func TestTheStoreARenewalLeavesIsTheOneV030Reads(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	requestGranted(t, f, store, 13*time.Hour, "jetson-1", "--agent", "claude")
	if code, _, stderr := runMain("info", "jetson-1"); code != 0 || !strings.Contains(stderr, renewedLine("anna_claude", pastHalfLife)) {
		t.Fatalf("info exit %d: %s", code, stderr)
	}
	stored, _, _ := store.Read(senderAccount("anna_claude"))
	seed, pass, _ := strings.Cut(stored, ":")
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
	if want := []string{"default-sender", "issuer-passes", "issuer-session", "renewal_anna_claude", "request-agents", "request-key_claude", "sender_anna_claude"}; !slices.Equal(files, want) {
		t.Fatalf("the store holds %v, want %v", files, want)
	}
	for _, account := range []string{"renewal:anna_claude", "issuer-passes", "request-agents"} {
		if value, _, _ := store.Read(account); !safeText.MatchString(value) {
			t.Fatalf("%s has characters the Keychain store refuses: %q", account, value)
		}
	}
	held, err := readJSON[map[string]issuedPass](store, issuerPassesAccount)
	if err != nil || len(held) != 2 || held[renewed.token.Jti] != (issuedPass{Exp: int64(renewed.token.Exp), Sub: "anna_claude"}) {
		t.Fatalf("issuer-passes after a renewal holds %+v (%v), want the old pass and %s", held, err, renewed.token.Jti)
	}
}

func TestAHalfWrittenStoreStillRenews(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 25*time.Hour, "jetson-1")
	item, _ := readRenewalItem(t, store, "anna")
	item.Jti, item.Granted = strings.Repeat("a", 32), time.Now().Unix()
	writeRenewalItem(t, store, "anna", item)
	code, stdout, stderr := runMain("info", "jetson-1")
	renewed, _ := loadIdentity(store, "anna")
	if code != 0 || renewed.token.Jti == old.token.Jti || stdout != "ran with pass "+renewed.token.Jti+"\n" || !strings.Contains(stderr, "device-access: got a pass of anna by your rule") {
		t.Fatalf("info with a half-written store: exit %d %q %q", code, stdout, stderr)
	}
}

func TestABundleKeptDuringARenewalIsStoredAfterIt(t *testing.T) {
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
	used := make(chan string, 1)
	f.with(func() {
		f.duringPass = func() {
			go func() {
				code, _, stderr := runMain("use", strings.TrimSpace(ownerBundle))
				used <- fmt.Sprintf("exit %d: %s", code, stderr)
			}()
			time.Sleep(500 * time.Millisecond)
		}
	})
	code, stdout, stderr := runMain("info", "jetson-1")
	renewed := strings.TrimPrefix(strings.TrimSpace(stdout), "ran with pass ")
	if code != 0 || renewed == byOwner.token.Jti || !strings.Contains(stderr, renewedLine("anna", pastHalfLife)) {
		t.Fatalf("info: exit %d %q %q", code, stdout, stderr)
	}
	if result := <-used; !strings.HasPrefix(result, "exit 0: ") {
		t.Fatalf("use %s", result)
	}
	if kept, err := loadIdentity(store, "anna"); err != nil || kept.token.Jti != byOwner.token.Jti {
		t.Fatalf("the pass kept after both is not the bundle's: %v", err)
	}
	if got := device.received(t); len(got) != 1 {
		t.Fatalf("the device got %d orders", len(got))
	}
}

func TestARenewalUnderAnotherNameKeepsThePassUnderThatName(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	f.with(func() { f.renamedSub = "ann" })
	code, stdout, stderr := runMain("info", "jetson-1")
	renamed, err := loadIdentity(store, "")
	if err != nil || code != 0 || renamed.name != "ann" || stdout != "ran with pass "+renamed.token.Jti+"\n" ||
		!strings.Contains(stderr, renewedLine("ann", pastHalfLife+"; the issuer names you ann now, not anna")) {
		t.Fatalf("info: exit %d %q %q (%v)", code, stdout, stderr, err)
	}
	if item, found := readRenewalItem(t, store, "ann"); !found || item.Jti != renamed.token.Jti {
		t.Fatalf("the item of ann: %+v", item)
	}
	if got := device.received(t); len(got) != 1 || got[0] != renamed.pass {
		t.Fatalf("the device got %d orders", len(got))
	}
}

func TestAnItemOfAPassFromAnApprovalRenewsByTheRule(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	item, _ := readRenewalItem(t, store, "anna")
	legacy := map[string]any{"jti": item.Jti, "sender_key": item.SenderKey, "devices": item.Devices, "kinds": item.Kinds, "days": item.Days,
		"granted": item.Granted, "via": "approval", "off": "it came from the owner's approval, so the issuer will not grant it again by rule"}
	if err := writeJSON(store, renewalAccount("anna"), legacy); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runMain("info", "jetson-1")
	renewed, _ := loadIdentity(store, "anna")
	if code != 0 || renewed.token.Jti == old.token.Jti || stdout != "ran with pass "+renewed.token.Jti+"\n" || !strings.Contains(stderr, renewedLine("anna", pastHalfLife)) {
		t.Fatalf("info with an item of a pass from an approval: exit %d %q %q", code, stdout, stderr)
	}
	if _, found := readRenewalItem(t, store, "anna"); !found {
		t.Fatal("no item after the renewal")
	}
}
