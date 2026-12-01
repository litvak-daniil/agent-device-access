package node

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/shortcode"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// What join does with a short code before it installs anything, against a fake gateway on the loopback: the record
// under the code's key is read over HTTP, verified, decrypted, and the invite in it checked like a pasted one.

func codeInvite(t *testing.T, gateway string, exp time.Time) string {
	t.Helper()
	_, owner, _ := ed25519.GenerateKey(nil)
	_, inviteKey, _ := ed25519.GenerateKey(nil)
	blob, err := wire.Sign(owner, wire.Invite{
		V: wire.Version, Typ: "invite", Name: "jetson-1", OwnerKey: wire.B64(owner.Public().(ed25519.PublicKey)),
		InviteSeed: wire.B64(inviteKey.Seed()), Gateways: []string{gateway}, Relays: []string{"ws://127.0.0.1:1"},
		Kinds: []string{"info", "exec"}, Exp: float64(exp.Unix()),
	})
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func putCode(t *testing.T, gateway string, code shortcode.Code, entries []string, timestamp uint64) {
	t.Helper()
	key := code.RecordKey()
	pub := key.Public().(ed25519.PublicKey)
	v, err := pkarr.BuildRecord(pub, entries)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pkarr.Sign(key, timestamp, v)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range (&pkarr.Client{Gateways: []string{gateway}, HTTP: http.DefaultClient}).PutAll(context.Background(), pub, packet) {
		if !result.OK() {
			t.Fatalf("put: %v", result)
		}
	}
}

func sealed(t *testing.T, code shortcode.Code, blob string) []string {
	t.Helper()
	seal, err := code.Seal(blob)
	if err != nil {
		t.Fatal(err)
	}
	return records.ShortInviteEntries(seal)
}

func joinWithCode(typed string, gateway string) (wire.Invite, error) {
	invite, _, _, err := readInvite(context.Background(), typed, []string{gateway})
	return invite, err
}

func TestACodeGivesTheInvite(t *testing.T) {
	gateway := fakes.NewGateway()
	defer gateway.Stop()
	code, _ := shortcode.New()
	blob := codeInvite(t, gateway.URL(), time.Now().Add(24*time.Hour))
	putCode(t, gateway.URL(), code, sealed(t, code, blob), uint64(time.Now().UnixMicro()))

	typed := strings.ToLower(code.String()) // as typed on the device
	invite, err := joinWithCode(typed, gateway.URL())
	if err != nil {
		t.Fatal(err)
	}
	want, _ := wire.OpenInvite(blob)
	if invite.Name != "jetson-1" || invite.InviteSeed != want.InviteSeed || invite.OwnerKey != want.OwnerKey {
		t.Fatalf("got %+v", invite)
	}
}

func TestAWrongCodeFailsCleanly(t *testing.T) {
	gateway := fakes.NewGateway()
	defer gateway.Stop()
	code, _ := shortcode.New()
	putCode(t, gateway.URL(), code, sealed(t, code, codeInvite(t, gateway.URL(), time.Now().Add(time.Hour))), uint64(time.Now().UnixMicro()))
	other, _ := shortcode.New()
	_, err := joinWithCode(other.String(), gateway.URL())
	if err == nil || !strings.Contains(err.Error(), "no gateway serves a record under the code "+other.String()) || !strings.Contains(err.Error(), ": 404") {
		t.Fatalf("%v", err)
	}
	_, err = joinWithCode("K7QM-3XRA-9TPU", gateway.URL())
	if err == nil || !strings.Contains(err.Error(), `'U' is not one of 0-9 A-Z without U`) {
		t.Fatalf("%v", err)
	}
}

func TestAnExpiredCodeFails(t *testing.T) {
	gateway := fakes.NewGateway()
	defer gateway.Stop()
	code, _ := shortcode.New()
	putCode(t, gateway.URL(), code, sealed(t, code, codeInvite(t, gateway.URL(), time.Now().Add(-time.Minute))), uint64(time.Now().UnixMicro()))
	_, err := joinWithCode(code.String(), gateway.URL())
	if err == nil || !strings.Contains(err.Error(), "the invite expired at") {
		t.Fatalf("%v", err)
	}
}

func TestAUsedUpCodeFails(t *testing.T) {
	gateway := fakes.NewGateway()
	defer gateway.Stop()
	code, _ := shortcode.New()
	first := uint64(time.Now().UnixMicro())
	putCode(t, gateway.URL(), code, sealed(t, code, codeInvite(t, gateway.URL(), time.Now().Add(time.Hour))), first)
	putCode(t, gateway.URL(), code, records.ShortInviteEntries(nil), first+1)
	_, err := joinWithCode(code.String(), gateway.URL())
	if err == nil || !strings.Contains(err.Error(), "is used up") {
		t.Fatalf("%v", err)
	}
}

// A record under the code's key that the code does not decrypt: someone who knows the code could write one, nobody
// else could sign it.
func TestARecordTheCodeDoesNotOpenFails(t *testing.T) {
	gateway := fakes.NewGateway()
	defer gateway.Stop()
	code, _ := shortcode.New()
	other, _ := shortcode.New()
	putCode(t, gateway.URL(), code, sealed(t, other, codeInvite(t, gateway.URL(), time.Now().Add(time.Hour))), uint64(time.Now().UnixMicro()))
	_, err := joinWithCode(code.String(), gateway.URL())
	if err == nil || !strings.Contains(err.Error(), "does not decrypt with this code") {
		t.Fatalf("%v", err)
	}
}

func TestNoGatewayAnswering(t *testing.T) {
	gateway := fakes.NewGateway()
	gateway.Stop()
	code, _ := shortcode.New()
	_, err := joinWithCode(code.String(), gateway.URL())
	if err == nil || !strings.Contains(err.Error(), "no gateway answered") {
		t.Fatalf("%v", err)
	}
}
