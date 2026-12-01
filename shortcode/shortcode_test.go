package shortcode

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// The vector of CONTRACT.md, "Short code": another implementation derives the same record key and sealing key.
func TestDerivationVector(t *testing.T) {
	code, err := Parse("K7QM-3XRA-9TPW")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(code.derive(SeedInfo)); got != "8c46bca1aefd8a32ccd594c2fdaebe4e03cddcafd96e8bd7e07235618be3c331" {
		t.Fatalf("seed %s", got)
	}
	if got := pkarr.ZEncode(code.RecordKey().Public().(ed25519.PublicKey)); got != "1p748jshf3hey6wect61f34d95ojt3xspgmb6omhngqah7q8p1do" {
		t.Fatalf("record key %s", got)
	}
	if got := hex.EncodeToString(code.derive(KeyInfo)); got != "18364e9d87509c017120a1e0cf21cf17b19bf2ee87124e5d075c60eef7e7712f" {
		t.Fatalf("sealing key %s", got)
	}
}

func TestParseReadsACodeAsTyped(t *testing.T) {
	for _, typed := range []string{"K7QM-3XRA-9TPW", "k7qm-3xra-9tpw", "K7QM 3XRA 9TPW", "K7QM3XRA9TPW"} {
		code, err := Parse(typed)
		if err != nil || code.String() != "K7QM-3XRA-9TPW" || code.Canonical() != "K7QM3XRA9TPW" {
			t.Fatalf("%q: %v %v", typed, code, err)
		}
	}
	// Crockford's decoding: I and L are 1, O is 0.
	if code, err := Parse("IL0O-0000-0000"); err != nil || code.Canonical() != "110000000000" {
		t.Fatalf("%v %v", code, err)
	}
	for _, bad := range []string{"K7QM-3XRA-9TPU", "K7QM-3XRA-9TP", "K7QM-3XRA-9TPWX", "K7QM-3XRA-9TP!", ""} {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("%q parsed", bad)
		}
	}
}

func TestNewCodesAreTwelveCharactersOfTheAlphabet(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		code, err := New()
		if err != nil {
			t.Fatal(err)
		}
		again, err := Parse(code.String())
		if err != nil || again != code || strings.Trim(code.Canonical(), alphabet) != "" {
			t.Fatalf("%v: %v", code, err)
		}
		seen[code.Canonical()] = true
	}
	if len(seen) != 1000 {
		t.Fatalf("%d distinct codes of 1000", len(seen))
	}
}

func TestIsCodeTellsACodeFromAnInvite(t *testing.T) {
	if !IsCode(" K7QM-3XRA-9TPW\n") || !IsCode("K7QM3XRA9TPU") || IsCode("eyJ2IjozfQ.c2ln") || IsCode(strings.Repeat("A", 21)) {
		t.Fatal("IsCode")
	}
}

func invite(t *testing.T, relays []string) string {
	t.Helper()
	_, owner, _ := ed25519.GenerateKey(nil)
	_, inviteKey, _ := ed25519.GenerateKey(nil)
	blob, err := wire.Sign(owner, wire.Invite{
		V: wire.Version, Typ: "invite", Name: strings.Repeat("n", 64), OwnerKey: wire.B64(owner.Public().(ed25519.PublicKey)),
		InviteSeed: wire.B64(inviteKey.Seed()), Gateways: wire.PublicGateways, Relays: relays, Kinds: []string{"info", "exec"},
		Exp: 1763740800,
	})
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

// The sealed invite comes back as the owner signed it, in a record that fits one Pkarr packet with the longest name
// and five relays (868 of 1000 bytes); with another code it does not open.
func TestSealedInviteRoundTripsThroughTheRecord(t *testing.T) {
	blob := invite(t, append([]string{"wss://relay.example.org", "wss://nostr.example.com"}, wire.PublicRelays...))
	code, _ := New()
	sealed, err := code.Seal(blob)
	if err != nil {
		t.Fatal(err)
	}
	key := code.RecordKey()
	pub := key.Public().(ed25519.PublicKey)
	v, err := pkarr.BuildRecord(pub, records.ShortInviteEntries(sealed))
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pkarr.Sign(key, 1, v)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := pkarr.Open(pub, packet.Payload())
	if err != nil {
		t.Fatal(err)
	}
	back, err := records.ParseShortInvite(pub, opened)
	if err != nil {
		t.Fatal(err)
	}
	got, err := code.Open(back)
	if err != nil || got != blob {
		t.Fatalf("%v; the invite changed: %t", err, got != blob)
	}
	if _, err := wire.OpenInvite(got); err != nil {
		t.Fatal(err)
	}
	other, _ := New()
	if _, err := other.Open(back); err == nil {
		t.Fatal("another code opened the invite")
	}
	back[len(back)-1] ^= 1
	if _, err := code.Open(back); err == nil {
		t.Fatal("an altered seal opened")
	}
}

func TestTheUsedUpRecordHoldsNoInvite(t *testing.T) {
	code, _ := New()
	key := code.RecordKey()
	pub := key.Public().(ed25519.PublicKey)
	v, err := pkarr.BuildRecord(pub, records.ShortInviteEntries(nil))
	if err != nil {
		t.Fatal(err)
	}
	packet, _ := pkarr.Sign(key, 2, v)
	sealed, err := records.ParseShortInvite(pub, packet)
	if err != nil || sealed != nil {
		t.Fatalf("%v %v", sealed, err)
	}
}

// With too many relays the record is over 1000 bytes, and building it fails.
func TestAnInviteTooLongForOneRecordFails(t *testing.T) {
	var relays []string
	for range 12 {
		relays = append(relays, "wss://relay-with-a-long-name.example.org")
	}
	code, _ := New()
	sealed, err := code.Seal(invite(t, relays))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pkarr.BuildRecord(code.RecordKey().Public().(ed25519.PublicKey), records.ShortInviteEntries(sealed)); err == nil || !strings.Contains(err.Error(), "over the 1000-byte limit") {
		t.Fatalf("%v", err)
	}
}
