// Package nostr builds, signs and checks NIP-01 events and talks to Nostr relays over websockets. Relays are trusted
// for nothing: every event is checked by its receiver. channel.go holds the channel's own events, which the node and
// the sender both build and read.
package nostr

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// NIP-01: "To obtain the event.id, we sha256 the serialized event", the serialization being the JSON array
// [0, pubkey, created_at, kind, tags, content] without whitespace, with only \n \" \\ \r \t \b \f escaped in
// strings; "sig" is the BIP340 Schnorr signature over secp256k1 of the id.

type Event struct {
	ID        string     `json:"id"`
	PubKey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Sig       string     `json:"sig"`
}

func (e *Event) serialize() []byte {
	var b bytes.Buffer
	b.WriteString("[0,")
	writeString(&b, e.PubKey)
	b.WriteByte(',')
	b.WriteString(strconv.FormatInt(e.CreatedAt, 10))
	b.WriteByte(',')
	b.WriteString(strconv.Itoa(e.Kind))
	b.WriteString(",[")
	for i, tag := range e.Tags {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('[')
		for j, s := range tag {
			if j > 0 {
				b.WriteByte(',')
			}
			writeString(&b, s)
		}
		b.WriteByte(']')
	}
	b.WriteString("],")
	writeString(&b, e.Content)
	b.WriteByte(']')
	return b.Bytes()
}

func writeString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\n':
			b.WriteString(`\n`)
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
}

// PubKeyHex is the x-only public key as NIP-01 writes it: 64 lowercase hex characters.
func PubKeyHex(key *btcec.PrivateKey) string {
	return hex.EncodeToString(schnorr.SerializePubKey(key.PubKey()))
}

// Sign sets pubkey, id and sig. The BIP340 auxiliary randomness is fresh per signature, as BIP340 recommends.
func (e *Event) Sign(key *btcec.PrivateKey) error {
	if e.Tags == nil {
		e.Tags = [][]string{}
	}
	e.PubKey = PubKeyHex(key)
	id := sha256.Sum256(e.serialize())
	e.ID = hex.EncodeToString(id[:])
	var aux [32]byte
	if _, err := rand.Read(aux[:]); err != nil {
		return err
	}
	sig, err := schnorr.Sign(key, id[:], schnorr.CustomNonce(aux))
	if err != nil {
		return err
	}
	e.Sig = hex.EncodeToString(sig.Serialize())
	return nil
}

// Verify recomputes the id from the fields and checks the signature against the event's pubkey.
func (e *Event) Verify() error {
	id := sha256.Sum256(e.serialize())
	if hex.EncodeToString(id[:]) != e.ID {
		return errors.New("the event id does not match its fields")
	}
	pub, err := hex.DecodeString(e.PubKey)
	if err != nil || len(pub) != 32 {
		return errors.New("the pubkey is not 32 bytes of hex")
	}
	sigBytes, err := hex.DecodeString(e.Sig)
	if err != nil || len(sigBytes) != 64 {
		return errors.New("the sig is not 64 bytes of hex")
	}
	key, err := schnorr.ParsePubKey(pub)
	if err != nil {
		return err
	}
	sig, err := schnorr.ParseSignature(sigBytes)
	if err != nil {
		return err
	}
	if !sig.Verify(id[:], key) {
		return errors.New("the event signature does not check")
	}
	return nil
}

// Tag returns the values after the name of the first tag with that name, or nil.
func (e *Event) Tag(name string) []string {
	for _, tag := range e.Tags {
		if len(tag) >= 2 && tag[0] == name {
			return tag[1:]
		}
	}
	return nil
}
