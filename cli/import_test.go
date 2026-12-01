package cli

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// TestImportSendsTheMacsLedgerAndNeverReadsTheOwnerKey is §3.8.5: the body of POST /import is the revocations item's
// rev_seq, timestamp_us and revoked, and the passes item, each exp in whole seconds rounded up; the owner key (a file
// of mode 0 here, which a read would fail on) is never read; the issuer's answer is printed.
func TestImportSendsTheMacsLedgerAndNeverReadsTheOwnerKey(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	revokedJti, liveJti := strings.Repeat("a", 32), strings.Repeat("b", 32)
	// The exps as the Python CLI of 16b7710 kept them (store_test.go), and one as the Go CLI keeps them.
	if err := writeJSON(store, passesAccount, map[string]float64{revokedJti: 1795268000.25, liveJti: 1795300000}); err != nil {
		t.Fatal(err)
	}
	state := revocations{RevSeq: 2, TimestampUs: 1795187811500246, Revoked: map[string]float64{revokedJti: 1795268000.25}}
	if err := writeJSON(store, revocationsAccount, state); err != nil {
		t.Fatal(err)
	}
	plantLocalOwnerItems(t, store, []string{ownerKeyAccount})
	code, stdout, stderr := runMain("import")
	if code != 0 || stdout != `{"applied":true,"passes_stored":2,"rev_seq":2,"revoked_stored":1,"timestamp_us":1795187811500246}`+"\n" ||
		!strings.Contains(stderr, "sent 2 passes and 1 revoked passes of owner record rev_seq 2 (timestamp 1795187811500246)") {
		t.Fatalf("import exit %d: %q %s", code, stdout, stderr)
	}
	f.with(func() {
		want := []contractImport{{RevSeq: 2, TimestampUs: 1795187811500246, Revoked: map[string]int64{revokedJti: 1795268001},
			Passes: map[string]int64{revokedJti: 1795268001, liveJti: 1795300000}}}
		if !reflect.DeepEqual(f.imports, want) || !slices.Equal(f.calls, []string{"POST /functions/v1/issuer/import"}) {
			t.Errorf("the body of POST /import %+v, calls %v", f.imports, f.calls)
		}
	})
	checkLocalOwnerItemsUntouched(t, store, []string{ownerKeyAccount})
	if after, err := readJSON[revocations](store, revocationsAccount); err != nil || !reflect.DeepEqual(after, state) {
		t.Fatalf("the revocations item changed: %+v %v", after, err)
	}
}

// TestImportOfAnEmptyLedgerFailsLoud: a store without passes and revocations is not the Mac's; nothing is sent, and the
// maps of a body are {} when the items are missing.
func TestImportOfAnEmptyLedgerFailsLoud(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	if code, _, stderr := runMain("import"); code != 1 || !strings.Contains(stderr, "holds no passes and no revocations: nothing to import") {
		t.Fatalf("import exit %d: %s", code, stderr)
	}
	if code, _, _ := runMain("import", "now"); code != 2 {
		t.Fatalf("import with an argument: exit %d, want the usage", code)
	}
	f.with(func() {
		if len(f.calls) != 0 {
			t.Errorf("calls %v", f.calls)
		}
	})
	if got := wholeSeconds(nil); got == nil || len(got) != 0 {
		t.Fatalf("wholeSeconds(nil) = %#v, want an empty map", got)
	}
}

// TestTheLocalRevokeRefusesAnOwnerRecordItDidNotPublish is §3.8.2 on the Mac: the Mac's own record on the board lets
// the next revoke go; a verified owner record newer than the Mac's state (the issuer's, after the move) stops the
// revoke before anything is stored or published.
func TestTheLocalRevokeRefusesAnOwnerRecordItDidNotPublish(t *testing.T) {
	f, store := newIssuerTest(t)
	t.Setenv(issuerEnv, "")
	if code, _, stderr := runMain("init"); code != 0 {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	if err := openKnownDevicesForTest(t).pin("jetson-1", randomKey()); err != nil {
		t.Fatal(err)
	}
	var jtis []string
	for _, user := range []string{"alice", "bob", "carol"} {
		code, stdout, stderr := runMain("pass", user, "--devices", "jetson-1", "--kinds", "info", "--days", "1")
		if code != 0 {
			t.Fatalf("pass exit %d: %s", code, stderr)
		}
		id, err := identityFromBundle(stdout, "stdout")
		if err != nil {
			t.Fatal(err)
		}
		jtis = append(jtis, id.token.Jti)
	}
	for _, jti := range jtis[:2] {
		if code, _, stderr := runMain("revoke", jti); code != 0 {
			t.Fatalf("revoke %s over the Mac's own record: exit %d %s", jti, code, stderr)
		}
	}
	before, err := readJSON[revocations](store, revocationsAccount)
	if err != nil || before.RevSeq != 2 {
		t.Fatalf("revocations %+v %v", before, err)
	}
	seed, _, _ := store.Read(ownerKeyAccount)
	ownerKey, err := wire.Seed(seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := ownerKey.Public().(ed25519.PublicKey)
	f.publish(ownerKey, records.OwnerEntries(1, []string{strings.Repeat("f", 32)})) // the issuer's record, newer
	foreign := f.gateway.Payload(pkarr.ZEncode(pub))
	packet, err := pkarr.Open(pub, foreign)
	if err != nil || packet.Timestamp <= before.TimestampUs {
		t.Fatalf("the foreign record: timestamp %d after the Mac's %d (%v)", packet.Timestamp, before.TimestampUs, err)
	}

	code, _, stderr := runMain("revoke", jtis[2])
	want := "the board holds an owner record this Mac did not publish (timestamp " + strconv.FormatUint(packet.Timestamp, 10) + "): revoke through the issuer"
	if code != 1 || !strings.Contains(stderr, want) {
		t.Fatalf("revoke over a foreign record: exit %d %s", code, stderr)
	}
	if after, err := readJSON[revocations](store, revocationsAccount); err != nil || !reflect.DeepEqual(after, before) {
		t.Fatalf("the revocations item changed: %+v %v", after, err)
	}
	if held := f.gateway.Payload(pkarr.ZEncode(pub)); string(held) != string(foreign) {
		t.Fatal("the gateway holds another owner record than the foreign one: the Mac published")
	}
	client := &pkarr.Client{Gateways: []string{f.gateway.URL()}, HTTP: http.DefaultClient}
	if newest, _ := client.GetNewest(context.Background(), pub); newest == nil || newest.Timestamp != packet.Timestamp {
		t.Fatal("the board's newest owner record is not the foreign one")
	}
	// The record left the board (a DHT item expires): the Mac verified it before, so it still does not write.
	f.gateway.Forget()
	if code, _, stderr := runMain("revoke", jtis[2]); code != 1 || !strings.Contains(stderr, want) {
		t.Fatalf("revoke after the board forgot the foreign record: exit %d %s", code, stderr)
	}
	if held := f.gateway.Held(); len(held) != 0 {
		t.Fatalf("the Mac published %v", held)
	}
	f.with(func() {
		if len(f.calls) != 0 {
			t.Errorf("the local mode called the issuer: %v", f.calls)
		}
	})
}

// TestALocalRevokeWithTheBoardDownStoresNothingSoItsRetryKeepsTheIssuersRevocations is §3.8.2 when no gateway answers
// the read before the write: the issuer's newer record is on the board, which is down; the revoke stores and publishes
// nothing, so the retry with the board up still compares the issuer's record with the Mac's last state and refuses,
// and the issuer's revoked pass stays listed.
func TestALocalRevokeWithTheBoardDownStoresNothingSoItsRetryKeepsTheIssuersRevocations(t *testing.T) {
	f, store := newIssuerTest(t)
	t.Setenv(issuerEnv, "")
	if code, _, stderr := runMain("init"); code != 0 {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	if err := openKnownDevicesForTest(t).pin("jetson-1", randomKey()); err != nil {
		t.Fatal(err)
	}
	var jtis []string
	for _, user := range []string{"alice", "bob"} {
		code, stdout, stderr := runMain("pass", user, "--devices", "jetson-1", "--kinds", "info", "--days", "1")
		if code != 0 {
			t.Fatalf("pass exit %d: %s", code, stderr)
		}
		id, err := identityFromBundle(stdout, "stdout")
		if err != nil {
			t.Fatal(err)
		}
		jtis = append(jtis, id.token.Jti)
	}
	if code, _, stderr := runMain("revoke", jtis[0]); code != 0 {
		t.Fatalf("revoke %s over an empty board: exit %d %s", jtis[0], code, stderr)
	}
	before, err := readJSON[revocations](store, revocationsAccount)
	if err != nil {
		t.Fatal(err)
	}
	seed, _, _ := store.Read(ownerKeyAccount)
	ownerKey, err := wire.Seed(seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := ownerKey.Public().(ed25519.PublicKey)
	issuerRevoked := strings.Repeat("e", 32)
	f.publish(ownerKey, records.OwnerEntries(1, []string{issuerRevoked})) // the issuer's record after the move, newer
	foreign := f.gateway.Payload(pkarr.ZEncode(pub))

	f.gateway.Set(func(g *fakes.Gateway) { g.Down = true })
	code, _, stderr := runMain("revoke", jtis[1])
	f.gateway.Set(func(g *fakes.Gateway) { g.Down = false })
	if code != 1 || !strings.Contains(stderr, "before the write no gateway answered the read of the owner record ("+f.gateway.URL()+": 503); nothing was stored or published: run device-access revoke "+jtis[1]+" again") {
		t.Fatalf("revoke with the board down: exit %d %s", code, stderr)
	}
	if after, err := readJSON[revocations](store, revocationsAccount); err != nil || !reflect.DeepEqual(after, before) {
		t.Fatalf("the revocations item changed with the board down: %+v %v", after, err)
	}

	code, _, stderr = runMain("revoke", jtis[1])
	packet, err := pkarr.Open(pub, f.gateway.Payload(pkarr.ZEncode(pub)))
	if err != nil {
		t.Fatal(err)
	}
	newest, err := records.ParseOwner(pub, packet)
	if err != nil || !newest.Jtis[issuerRevoked] || string(packet.Payload()) != string(foreign) {
		t.Fatalf("after the retry the board's owner record is rev_seq %d with %v, not the issuer's listing %s (%v)", newest.RevSeq, newest.Jtis, issuerRevoked, err)
	}
	want := "the board holds an owner record this Mac did not publish (timestamp " + strconv.FormatUint(packet.Timestamp, 10) + "): revoke through the issuer"
	if code != 1 || !strings.Contains(stderr, want) {
		t.Fatalf("the retry with the board up: exit %d %s", code, stderr)
	}
}
