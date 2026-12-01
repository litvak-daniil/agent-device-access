package envelope

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestEnvelopeRoundTripAndRefusals(t *testing.T) {
	device, _ := ecdh.X25519().GenerateKey(rand.Reader)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	plaintext := []byte("test order")
	sealed, err := Seal(device.PublicKey(), plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != len(plaintext)+Overhead || Overhead != 61 {
		t.Fatalf("envelope is %d bytes, overhead %d", len(sealed), Overhead)
	}
	opened, err := Open(device, sealed)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open: %q %v", opened, err)
	}
	if _, err := Open(other, sealed); err == nil {
		t.Fatal("another key opened the envelope")
	}
	for _, i := range []int{0, 1, 40, len(sealed) - 1} {
		changed := bytes.Clone(sealed)
		changed[i] ^= 1
		if _, err := Open(device, changed); err == nil {
			t.Fatalf("a change at byte %d still opens", i)
		}
	}
	if _, err := Open(device, sealed[:Overhead-1]); err == nil {
		t.Fatal("a cut envelope opens")
	}
}
