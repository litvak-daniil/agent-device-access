// Package shortcode is the short code a person types on a device instead of pasting the invite (CONTRACT.md,
// "Short code"): 12 Crockford base32 characters, 60 random bits, shown as three groups of four (K7QM-3XRA-9TPW).
// Two keys derive from the code: an Ed25519 key the owner publishes a board record under, and a ChaCha20-Poly1305
// key that seals the invite inside that record. Whoever knows the code can read the invite, as whoever saw the long
// line could; whoever does not sees a record under a key with no link to the device, the owner or the code.
//
//	key  = HKDF-SHA256(secret = the 12 characters in canonical form (ASCII, upper case, no "-"), salt = Salt, info, 32)
//	seal = nonce (12 random bytes) || ChaCha20-Poly1305(key = the key of KeyInfo, nonce, plaintext, no AAD)
//	plaintext = the invite's signature (64 bytes) || the invite's JSON payload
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
	// alphabet is Crockford's base32: the digits and the letters without I, L, O and U.
	alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	length   = 12
	group    = 4
	// maxText is the longest argument taken for a code: 12 characters, the dashes and some spaces. A longer one, or
	// one with a ".", is a long invite.
	maxText = 20
)

// Code is a short code in canonical form: 12 characters of alphabet.
type Code struct{ canonical string }

// New draws 60 random bits.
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

// IsCode says whether join's argument is meant as a code rather than a long invite: no "." (every signed blob has one)
// and at most 20 characters. Parse then says what is wrong with it.
func IsCode(text string) bool {
	text = strings.TrimSpace(text)
	return len(text) <= maxText && !strings.Contains(text, ".")
}

// Parse reads a code as typed: case does not matter, "-" and spaces are dropped, and as Crockford's decoding says, I
// and L read as 1, O as 0. U, any other character, or another length is an error.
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

// String is the code in three groups of four, as add prints it.
func (c Code) String() string {
	return c.canonical[:group] + "-" + c.canonical[group:2*group] + "-" + c.canonical[2*group:]
}

// Canonical is the form the keys derive from, and the one the owner's store keeps.
func (c Code) Canonical() string { return c.canonical }

func (c Code) derive(info string) []byte {
	key, err := hkdf.Key(sha256.New, []byte(c.canonical), []byte(Salt), info, 32)
	if err != nil {
		panic(err) // hkdf.Key fails only for a length over 255*32 bytes
	}
	return key
}

// RecordKey is the key of the board record that holds the sealed invite.
func (c Code) RecordKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(c.derive(SeedInfo))
}

// Seal encrypts a signed invite blob (P.S) for the record.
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

// Open decrypts what Seal made and gives the invite blob back as the owner signed it: P is b64 of the payload's
// bytes, so it is the same text the signature covers.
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
