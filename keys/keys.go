// Package keys derives a party's transport keys from its Ed25519 seed, so that each party keeps one secret
// (CONTRACT.md, "Parties and keys"): key = HKDF-SHA256(ikm = seed, salt = 32 zero bytes, info, 32 bytes).
package keys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"

	"github.com/btcsuite/btcd/btcec/v2"
)

const (
	NostrInfo  = "agent-device-access/v3/nostr-secp256k1"
	X25519Info = "agent-device-access/v3/x25519"
)

// Transport holds the keys a party uses on the channel: its Nostr identity and the X25519 key envelopes are sealed to.
type Transport struct {
	Nostr  *btcec.PrivateKey
	X25519 *ecdh.PrivateKey
}

func derive(seed []byte, info string) ([]byte, error) {
	return hkdf.Key(sha256.New, seed, make([]byte, sha256.Size), info, 32)
}

func Derive(seed []byte) (Transport, error) {
	if len(seed) != ed25519.SeedSize {
		return Transport{}, errors.New("an Ed25519 seed is 32 bytes")
	}
	nostrSecret, err := derive(seed, NostrInfo)
	if err != nil {
		return Transport{}, err
	}
	// A secp256k1 secret must be in [1, n-1]; 32 HKDF bytes fall outside with probability about 2^-128.
	var scalar btcec.ModNScalar
	if overflow := scalar.SetByteSlice(nostrSecret); overflow || scalar.IsZero() {
		return Transport{}, errors.New("the derived Nostr secret is not a valid secp256k1 key")
	}
	boxSecret, err := derive(seed, X25519Info)
	if err != nil {
		return Transport{}, err
	}
	box, err := ecdh.X25519().NewPrivateKey(boxSecret)
	if err != nil {
		return Transport{}, err
	}
	return Transport{Nostr: btcec.PrivKeyFromScalar(&scalar), X25519: box}, nil
}
