// Package wire holds what the hub's function, the device and the CLI write and read: signed blobs, orders, answers,
// invites.
package wire

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

var ErrBadBlob = errors.New("bad signed blob")

// B64 is base64url without padding.
func B64(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func Unb64(text string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(text)
}

// PublicKey checks the length: ed25519.Verify panics on a wrong one.
func PublicKey(text string) (ed25519.PublicKey, error) {
	raw, err := Unb64(text)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not b64 of a 32-byte public key")
	}
	return ed25519.PublicKey(raw), nil
}

func Seed(text string) (ed25519.PrivateKey, error) {
	raw, err := Unb64(strings.TrimSpace(text))
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, errors.New("not b64 of a 32-byte seed")
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// Sign returns P + "." + b64(signature), where P = b64(JSON payload) and the signature covers the ASCII bytes of P.
func Sign(priv ed25519.PrivateKey, payload any) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	p := B64(raw)
	return p + "." + B64(ed25519.Sign(priv, []byte(p))), nil
}

// Open checks the signature over the P it received and only then decodes the payload into out.
func Open(pub ed25519.PublicKey, blob string, out any) error {
	p, sigText, ok := strings.Cut(blob, ".")
	if !ok || strings.Contains(sigText, ".") {
		return ErrBadBlob
	}
	sig, err := Unb64(sigText)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadBlob
	}
	if !ed25519.Verify(pub, []byte(p), sig) {
		return ErrBadBlob
	}
	raw, err := Unb64(p)
	if err != nil {
		return ErrBadBlob
	}
	return json.Unmarshal(raw, out)
}

// Peek decodes the payload WITHOUT checking the signature.
func Peek(blob string, out any) error {
	p, _, _ := strings.Cut(blob, ".")
	raw, err := Unb64(p)
	if err != nil {
		return ErrBadBlob
	}
	return json.Unmarshal(raw, out)
}
