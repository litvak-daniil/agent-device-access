package keys

import (
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// The seed 00 01 02 .. 1f gives these public keys; tests/test_keys.py checks the same vector, so the node and the
// CLI derive the same transport keys from one seed.
const (
	vectorNostr  = "abfb0a7d7b4d194a47c2a848f2bda40d03daffb0921ef68891ea56ea519efa78"
	vectorX25519 = "1c7182d209559fc93fc40f5b06a26d2252249690a0ac524ceaa35e3f5babe80f"
)

func TestDeriveMatchesTheSharedVector(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	keys, err := Derive(seed)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(schnorr.SerializePubKey(keys.Nostr.PubKey())); got != vectorNostr {
		t.Fatalf("nostr %s", got)
	}
	if got := hex.EncodeToString(keys.X25519.PublicKey().Bytes()); got != vectorX25519 {
		t.Fatalf("x25519 %s", got)
	}
	if _, err := Derive(seed[:31]); err == nil {
		t.Fatal("a 31-byte seed was taken")
	}
}
