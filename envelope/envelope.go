// Package envelope seals envelope v1: 0x01 || E (32) || nonce (12) || ChaCha20-Poly1305 ciphertext, with key =
// HKDF-SHA256(X25519(e, R), salt E || R, Info) and AAD = 0x01 || E || R. It does not authenticate the sender.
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
	Overhead   = headerSize + chacha20poly1305.Overhead
)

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
