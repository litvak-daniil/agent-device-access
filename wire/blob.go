// Package wire holds what the device and the CLI both write and read (CONTRACT.md, "Encoding" and "Payloads"):
// signed blobs, the token (the pass), the order, the answer, the invite, and the patterns of names and ids.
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

// PublicKey turns b64 of 32 raw bytes into a key. ed25519.Verify panics on a wrong length, so check it here.
func PublicKey(text string) (ed25519.PublicKey, error) {
	raw, err := Unb64(text)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrBadBlob
	}
	return ed25519.PublicKey(raw), nil
}

// Seed turns b64 of a 32-byte seed into the private key.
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

// Open checks the signature over the received P and only then decodes the payload into out.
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

// Peek decodes the payload WITHOUT checking the signature: for the key an invite says it is signed by, for a sender
// reading its own pass, and for an order's id (PeekOrder).
func Peek(blob string, out any) error {
	p, _, _ := strings.Cut(blob, ".")
	raw, err := Unb64(p)
	if err != nil {
		return ErrBadBlob
	}
	return json.Unmarshal(raw, out)
}
