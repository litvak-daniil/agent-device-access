package cli

// The local revoke's guards (owner_local.go checkNoNewerOwnerRecord): one writer of the owner record.

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

func TestTheLocalRevokeRefusesAnOwnerRecordItDidNotPublish(t *testing.T) {
	f, store := newIssuerTest(t)
	t.Setenv(issuerEnv, "")
	makeOwnerKey(t, store)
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
	f.publish(ownerKey, records.OwnerEntries(1, []string{strings.Repeat("f", 32)}))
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

func TestALocalRevokeWithTheBoardDownStoresNothingSoItsRetryKeepsTheIssuersRevocations(t *testing.T) {
	f, store := newIssuerTest(t)
	t.Setenv(issuerEnv, "")
	makeOwnerKey(t, store)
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
	f.publish(ownerKey, records.OwnerEntries(1, []string{issuerRevoked}))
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
