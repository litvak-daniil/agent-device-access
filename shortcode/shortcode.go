// Package shortcode is the 12-character Crockford base32 code (60 random bits) a person types instead of the invite.
// Whoever knows it can read the invite; to anyone else its record's key links to no device, owner or code.
package shortcode

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	Salt     = "agent-device-access/short-invite/v1"
	SeedInfo = "agent-device-access/short-invite/v1/pkarr-ed25519-seed"
	KeyInfo  = "agent-device-access/short-invite/v1/chacha20poly1305-key"
	alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	length   = 12
	group    = 4
	maxText  = 20
)

type Code struct{ canonical string }

func New() (Code, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Code{}, err
	}
	bits := binary.BigEndian.Uint64(raw[:]) >> 4
	text := make([]byte, length)
	for i := length - 1; i >= 0; i-- {
		text[i] = alphabet[bits&31]
		bits >>= 5
	}
	return Code{canonical: string(text)}, nil
}

func IsCode(text string) bool {
	text = strings.TrimSpace(text)
	return len(text) <= maxText && !strings.Contains(text, ".")
}

// Parse ignores case, "-" and spaces, and reads I and L as 1 and O as 0, as Crockford's decoding does.
func Parse(text string) (Code, error) {
	var canonical strings.Builder
	for _, r := range strings.ToUpper(text) {
		switch {
		case r == '-' || r == ' ':
			continue
		case r == 'I' || r == 'L':
			r = '1'
		case r == 'O':
			r = '0'
		case !strings.ContainsRune(alphabet, r):
			return Code{}, fmt.Errorf("%q is not a short code: %q is not one of 0-9 A-Z without U", text, r)
		}
		canonical.WriteRune(r)
	}
	if canonical.Len() != length {
		return Code{}, fmt.Errorf("%q is not a short code: it has %d characters, a code has %d (like K7QM-3XRA-9TPW)", text, canonical.Len(), length)
	}
	return Code{canonical: canonical.String()}, nil
}

func (c Code) String() string {
	return c.canonical[:group] + "-" + c.canonical[group:2*group] + "-" + c.canonical[2*group:]
}

func (c Code) Canonical() string { return c.canonical }

func (c Code) derive(info string) []byte {
	key, err := hkdf.Key(sha256.New, []byte(c.canonical), []byte(Salt), info, 32)
	if err != nil {
		panic(err) // hkdf.Key fails only for a length over 255*32 bytes
	}
	return key
}

func (c Code) RecordKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(c.derive(SeedInfo))
}

func (c Code) Seal(inviteBlob string) ([]byte, error) {
	p, s, ok := strings.Cut(inviteBlob, ".")
	payload, errP := wire.Unb64(p)
	sig, errS := wire.Unb64(s)
	if !ok || errP != nil || errS != nil || len(sig) != ed25519.SignatureSize {
		return nil, wire.ErrBadBlob
	}
	aead, err := chacha20poly1305.New(c.derive(KeyInfo))
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize, chacha20poly1305.NonceSize+len(sig)+len(payload)+chacha20poly1305.Overhead)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, append(sig, payload...), nil), nil
}

// Open gives the invite blob back as signed: P is b64 of the payload's bytes, the text the signature covers.
func (c Code) Open(sealed []byte) (string, error) {
	aead, err := chacha20poly1305.New(c.derive(KeyInfo))
	if err != nil {
		return "", err
	}
	if len(sealed) < chacha20poly1305.NonceSize+chacha20poly1305.Overhead+ed25519.SignatureSize {
		return "", errors.New("the sealed invite is too short")
	}
	plain, err := aead.Open(nil, sealed[:chacha20poly1305.NonceSize], sealed[chacha20poly1305.NonceSize:], nil)
	if err != nil {
		return "", errors.New("the sealed invite does not decrypt with this code")
	}
	if len(plain) < ed25519.SignatureSize {
		return "", errors.New("the sealed invite is too short")
	}
	return wire.B64(plain[ed25519.SignatureSize:]) + "." + wire.B64(plain[:ed25519.SignatureSize]), nil
}
