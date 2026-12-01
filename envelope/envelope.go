// Package envelope seals and opens envelope v1, the content of every channel event (CONTRACT.md, "Channel"):
//
//	offset  size  field
//	0       1     version = 0x01
//	1       32    E, a fresh X25519 public key (one per envelope)
//	33      12    nonce, random
//	45      n+16  ChaCha20-Poly1305 ciphertext and tag of the plaintext
//
// key = HKDF-SHA256(secret = X25519(e, R), salt = E || R, info = Info), 32 bytes; AAD = version || E || R, where R
// is the recipient's static X25519 public key. The envelope gives confidentiality and integrity towards R only: it
// does not say who sent it. Who may order what stays the job of the signed token and order inside it.
package envelope

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	version    = 1
	Info       = "agent-device-access/public-transport/envelope/v1"
	headerSize = 1 + 32 + chacha20poly1305.NonceSize
	// Overhead is what an envelope adds to its plaintext.
	Overhead = headerSize + chacha20poly1305.Overhead
)

// aead is the cipher of one envelope: its key comes from the shared secret, bound to both public keys.
func aead(shared, ephemeral, recipient []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, shared, slices.Concat(ephemeral, recipient), Info, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(k)
}

func Seal(recipient *ecdh.PublicKey, plaintext []byte) ([]byte, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(recipient)
	if err != nil {
		return nil, err
	}
	e, r := eph.PublicKey().Bytes(), recipient.Bytes()
	box, err := aead(shared, e, r)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	header := slices.Concat([]byte{version}, e, nonce)
	return box.Seal(header, nonce, plaintext, slices.Concat([]byte{version}, e, r)), nil
}

func Open(own *ecdh.PrivateKey, sealed []byte) ([]byte, error) {
	if len(sealed) < Overhead {
		return nil, errors.New("the envelope is too short")
	}
	if sealed[0] != version {
		return nil, errors.New("unknown envelope version")
	}
	e := sealed[1:33]
	nonce := sealed[33:headerSize]
	ephemeral, err := ecdh.X25519().NewPublicKey(e)
	if err != nil {
		return nil, err
	}
	shared, err := own.ECDH(ephemeral)
	if err != nil {
		return nil, err
	}
	r := own.PublicKey().Bytes()
	box, err := aead(shared, e, r)
	if err != nil {
		return nil, err
	}
	return box.Open(nil, nonce, sealed[headerSize:], slices.Concat([]byte{version}, e, r))
}
