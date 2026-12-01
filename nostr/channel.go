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

// Ephemeral kinds (NIP-01: 20000 <= kind < 30000). Answers go out in ChunkBytes pieces: nos.lol refused an
// 82,495-byte event, and a 40 KiB piece makes an event of about 55 KB.
const (
	OrderKind  = 25801
	AnswerKind = 25802
	ChunkBytes = 40 * 1024
	MaxChunks  = 64
)

var (
	ErrContentNotBase64    = errors.New("the content is not base64")
	ErrEnvelopeDoesNotOpen = errors.New("the envelope does not open")
)

// Filter asks for live events of kind tagged p=key: limit 0 asks for none the relay stored.
func Filter(kind int, key string) map[string]any {
	return map[string]any{"kinds": []int{kind}, "#p": []string{key}, "limit": 0}
}

// OrderEvent seals message to the device's X25519 key; the caller keeps it within ChunkBytes.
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

// Chunk is (index, count) of an answer piece, (0, 1) of a whole answer; false for a malformed chunk tag.
func Chunk(e Event) (int, int, bool) {
	i := slices.IndexFunc(e.Tags, func(tag []string) bool { return len(tag) > 0 && tag[0] == "chunk" })
	if i < 0 {
		return 0, 1, true
	}
	tag := e.Tags[i] // a bare ["chunk"] is malformed, not absent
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

func sealContent(recipient *ecdh.PublicKey, plaintext []byte) (string, error) {
	sealed, err := envelope.Seal(recipient, plaintext)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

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
