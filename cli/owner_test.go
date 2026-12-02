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
)

// Two gateways serve enrollment records under one invite for different node keys: add pins neither.
func TestEnrollmentRefusesRecordsForDifferentDevices(t *testing.T) {
	first, second := fakes.NewGateway(), fakes.NewGateway()
	t.Cleanup(first.Stop)
	t.Cleanup(second.Stop)
	_, invite, _ := ed25519.GenerateKey(rand.Reader)
	for _, gateway := range []*fakes.Gateway{first, second} {
		nodePub, _, _ := ed25519.GenerateKey(rand.Reader)
		v, err := pkarr.BuildRecord(invite.Public().(ed25519.PublicKey), records.EnrollmentEntries("raced-box", nodePub))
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
	o := &owner{board: &board{client: &pkarr.Client{Gateways: []string{first.URL(), second.URL()}, HTTP: pkarr.HTTPClient()}}}
	if _, err := o.enrollment("raced-box", invite.Public().(ed25519.PublicKey)); err == nil || !strings.Contains(err.Error(), "for different devices") {
		t.Fatalf("enrollment of two different records: %v", err)
	}
}
