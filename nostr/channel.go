package nostr

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/litvak-daniil/agent-device-access/envelope"
)

// The channel of contract v3 (CONTRACT.md, "Channel" 2-5), what the node and the sender both build and read: the two
// kinds of event, the order event, the answer events, their content, and the subscription each side holds. What each
// side does with the events (CONTRACT.md, "Channel" 7 and 8) stays on its side: node/link.go and channel/channel.go.

// The channel's event kinds (ephemeral, NIP-01: 20000 <= kind < 30000), and the size of an answer piece: a signed
// answer longer than ChunkBytes goes out in pieces of that size, at most MaxChunks; an order message goes in one event
// (nos.lol refused an 82,495-byte event in the probe of 2026-11-20; a 40 KiB piece makes an event of about 55 KB).
const (
	OrderKind  = 25801
	AnswerKind = 25802
	ChunkBytes = 40 * 1024
	MaxChunks  = 64
)

// Why the content of a channel event does not open.
var (
	ErrContentNotBase64    = errors.New("the content is not base64")
	ErrEnvelopeDoesNotOpen = errors.New("the envelope does not open")
)

// Filter asks a relay for the events of one kind whose tag p is key, from now on: limit 0 asks for none it stored.
func Filter(kind int, key string) map[string]any {
	return map[string]any{"kinds": []int{kind}, "#p": []string{key}, "limit": 0}
}

// OrderEvent carries an order message to a device (CONTRACT.md, "Channel" 3): tag p is the device's Nostr key, the
// content is sealed to the device's X25519 key. The caller keeps the message within ChunkBytes.
func OrderEvent(sender *btcec.PrivateKey, createdAt int64, deviceNostr string, deviceX25519 *ecdh.PublicKey, message []byte) (Event, error) {
	content, err := sealContent(deviceX25519, message)
	if err != nil {
		return Event{}, err
	}
	e := Event{CreatedAt: createdAt, Kind: OrderKind, Tags: [][]string{{"p", deviceNostr}}, Content: content}
	if err := e.Sign(sender); err != nil {
		return Event{}, err
	}
	return e, nil
}

// AnswerEvents carry a signed answer back (CONTRACT.md, "Channel" 4): tag p is the key that signed the order event,
// tag e that event's id, the content is sealed to the order's reply key. An answer longer than ChunkBytes goes out in
// pieces of ChunkBytes, each with the tag ["chunk", <index>, <count>]; Chunk reads it.
func AnswerEvents(device *btcec.PrivateKey, createdAt int64, orderSigner, orderEvent string, reply *ecdh.PublicKey, answer []byte) ([]Event, error) {
	pieces := split(answer, ChunkBytes)
	events := make([]Event, len(pieces))
	for i, piece := range pieces {
		content, err := sealContent(reply, piece)
		if err != nil {
			return nil, err
		}
		tags := [][]string{{"p", orderSigner}, {"e", orderEvent}}
		if len(pieces) > 1 {
			tags = append(tags, []string{"chunk", strconv.Itoa(i), strconv.Itoa(len(pieces))})
		}
		events[i] = Event{CreatedAt: createdAt, Kind: AnswerKind, Tags: tags, Content: content}
		if err := events[i].Sign(device); err != nil {
			return nil, err
		}
	}
	return events, nil
}

func split(data []byte, size int) [][]byte {
	var pieces [][]byte
	for len(data) > size {
		pieces = append(pieces, data[:size])
		data = data[size:]
	}
	return append(pieces, data)
}

// Chunk is (index, count) of an answer piece, (0, 1) of a whole answer; false for a chunk tag that is not two numbers
// with 0 <= index < count <= MaxChunks.
func Chunk(e Event) (int, int, bool) {
	i := slices.IndexFunc(e.Tags, func(tag []string) bool { return len(tag) > 0 && tag[0] == "chunk" })
	if i < 0 {
		return 0, 1, true
	}
	tag := e.Tags[i] // a bare ["chunk"] is a chunk tag without its numbers, not no chunk tag
	if len(tag) < 3 {
		return 0, 0, false
	}
	index, err1 := strconv.Atoi(tag[1])
	count, err2 := strconv.Atoi(tag[2])
	if err1 != nil || err2 != nil || index < 0 || index >= count || count > MaxChunks {
		return 0, 0, false
	}
	return index, count, true
}

// sealContent is the content of a channel event: base64 (standard, padded) of envelope v1 sealed to the recipient.
func sealContent(recipient *ecdh.PublicKey, plaintext []byte) (string, error) {
	sealed, err := envelope.Seal(recipient, plaintext)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// OpenContent opens what sealContent made with own's public key; the error is ErrContentNotBase64 or
// ErrEnvelopeDoesNotOpen.
func OpenContent(own *ecdh.PrivateKey, content string) ([]byte, error) {
	sealed, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		return nil, ErrContentNotBase64
	}
	plaintext, err := envelope.Open(own, sealed)
	if err != nil {
		return nil, ErrEnvelopeDoesNotOpen
	}
	return plaintext, nil
}
