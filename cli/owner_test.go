package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// publishEnrollment plays a device's join: its enrollment record for name, under the invite, on the gateway.
func publishEnrollment(t *testing.T, gateway *fakes.Gateway, invite ed25519.PrivateKey, name string) {
	t.Helper()
	nodePub, _, _ := ed25519.GenerateKey(rand.Reader)
	v, err := pkarr.BuildRecord(invite.Public().(ed25519.PublicKey), records.EnrollmentEntries(name, nodePub))
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pkarr.Sign(invite, uint64(time.Now().UnixMicro()), v)
	if err != nil {
		t.Fatal(err)
	}
	client := &pkarr.Client{Gateways: []string{gateway.URL()}, HTTP: pkarr.HTTPClient()}
	if results := client.PutAll(context.Background(), invite.Public().(ed25519.PublicKey), packet); !pkarr.AnyOK(results) {
		t.Fatalf("put: %s", pkarr.ResultsText(results))
	}
}

func ownerOnBoard(gateways ...*fakes.Gateway) *owner {
	urls := make([]string, 0, len(gateways))
	for _, gateway := range gateways {
		urls = append(urls, gateway.URL())
	}
	return &owner{board: &board{client: &pkarr.Client{Gateways: urls, HTTP: pkarr.HTTPClient()}}}
}

// Two gateways serve enrollment records under one invite for different node keys: add pins neither.
func TestEnrollmentRefusesRecordsForDifferentDevices(t *testing.T) {
	first, second := fakes.NewGateway(), fakes.NewGateway()
	t.Cleanup(first.Stop)
	t.Cleanup(second.Stop)
	_, invite, _ := ed25519.GenerateKey(rand.Reader)
	publishEnrollment(t, first, invite, "raced-box")
	publishEnrollment(t, second, invite, "raced-box")
	o := ownerOnBoard(first, second)
	if _, err := o.enrollment("raced-box", invite.Public().(ed25519.PublicKey)); err == nil || !strings.Contains(err.Error(), "for different devices") {
		t.Fatalf("enrollment of two different records: %v", err)
	}
}

// A record read after the wait ended is not taken: the line may have been run after add gave up, near the invite's end.
func TestWaitForEnrollmentTakesNoRecordAfterTheDeadline(t *testing.T) {
	gateway := fakes.NewGateway()
	t.Cleanup(gateway.Stop)
	_, invite, _ := ed25519.GenerateKey(rand.Reader)
	publishEnrollment(t, gateway, invite, "late-box")
	_, err := ownerOnBoard(gateway).waitForEnrollment("late-box", invite.Public().(ed25519.PublicKey), time.Now().Add(-time.Second))
	if err == nil || !strings.Contains(err.Error(), "late-box did not join in time") {
		t.Fatalf("a record found after the deadline: %v", err)
	}
}

func TestAddRefusesAWaitThatIsNotPositive(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	for _, wait := range []string{"0s", "-1m"} {
		code, stdout, _ := runMain("add", "jetson-1", "--arch", "arm64", "--sha256", strings.Repeat("ab", 32), "--wait", wait)
		if code != 2 || stdout != "" {
			t.Errorf("add --wait %s: exit %d, printed %q", wait, code, stdout)
		}
	}
	f.with(func() {
		if len(f.invites) != 0 {
			t.Errorf("add signed %d invites", len(f.invites))
		}
	})
}

// The invite lives as long as add waits, plus the margin for the device's clock, at most a day: a line pasted after
// add gave up does not install a device that no add pins.
func TestTheInviteExpiresWhenAddStopsWaiting(t *testing.T) {
	for _, c := range []struct {
		wait   string
		expiry time.Duration
	}{{"1m", 6 * time.Minute}, {"24h", 24 * time.Hour}} {
		f, store := newIssuerTest(t)
		f.loggedIn(t, store)
		f.with(func() { f.joinOnSign = true })
		fakeGitHubRelease(t)
		before := time.Now()
		if code, _, stderr := runMain("add", "jetson-1", "--wait", c.wait); code != 0 {
			t.Fatalf("add --wait %s exit %d: %s", c.wait, code, stderr)
		}
		var invites []wire.Invite
		f.with(func() { invites = f.invites })
		exp := time.Unix(int64(invites[0].Exp), 0)
		if exp.Before(before.Add(c.expiry-2*time.Second)) || exp.After(time.Now().Add(c.expiry)) {
			t.Errorf("add --wait %s: the invite expires %s after add started, want %s", c.wait, exp.Sub(before), c.expiry)
		}
	}
}
