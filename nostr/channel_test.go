package nostr

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func TestTheFilterBytes(t *testing.T) {
	got, _ := json.Marshal(Filter(OrderKind, "ab"))
	if string(got) != `{"#p":["ab"],"kinds":[25801],"limit":0}` {
		t.Fatalf("filter %s", got)
	}
}

// An order event is addressed to the device's Nostr key and opens only with the device's X25519 key.
func TestAnOrderEventOpensOnlyWithTheDevicesKey(t *testing.T) {
	sender, device := mustNostrKey(t), mustNostrKey(t)
	deviceX25519, other := mustX25519(t), mustX25519(t)
	message := []byte(`{"token":"t","order":"o"}`)
	e, err := OrderEvent(sender, 7, PubKeyHex(device), deviceX25519.PublicKey(), message)
	if err != nil || e.Verify() != nil || e.PubKey != PubKeyHex(sender) || e.Kind != OrderKind || e.CreatedAt != 7 {
		t.Fatalf("%+v %v", e, err)
	}
	if !reflect.DeepEqual(e.Tags, [][]string{{"p", PubKeyHex(device)}}) {
		t.Fatalf("tags %v", e.Tags)
	}
	if opened, err := OpenContent(deviceX25519, e.Content); err != nil || !bytes.Equal(opened, message) {
		t.Fatalf("open: %q %v", opened, err)
	}
	if _, err := OpenContent(other, e.Content); !errors.Is(err, ErrEnvelopeDoesNotOpen) {
		t.Fatalf("another key: %v", err)
	}
	if _, err := OpenContent(deviceX25519, "not base64"); !errors.Is(err, ErrContentNotBase64) {
		t.Fatalf("not base64: %v", err)
	}
}

// A long answer goes out in pieces of ChunkBytes that Chunk numbers and that join back; an answer of ChunkBytes or
// less goes out whole, without a chunk tag.
func TestAnswerEventsSplitAndJoin(t *testing.T) {
	device, reply := mustNostrKey(t), mustX25519(t)
	orderSigner, orderEvent := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	answer := bytes.Repeat([]byte("x"), 2*ChunkBytes+5)
	events, err := AnswerEvents(device, 7, orderSigner, orderEvent, reply.PublicKey(), answer)
	if err != nil || len(events) != 3 {
		t.Fatalf("%d events, %v", len(events), err)
	}
	var joined []byte
	for i, e := range events {
		if e.Verify() != nil || e.PubKey != PubKeyHex(device) || e.Kind != AnswerKind || e.Tag("p")[0] != orderSigner || e.Tag("e")[0] != orderEvent {
			t.Fatalf("event %d: %+v", i, e)
		}
		if index, count, ok := Chunk(e); index != i || count != 3 || !ok {
			t.Fatalf("event %d: chunk %d of %d, %v", i, index, count, ok)
		}
		piece, err := OpenContent(reply, e.Content)
		if err != nil {
			t.Fatal(err)
		}
		joined = append(joined, piece...)
	}
	if !bytes.Equal(joined, answer) {
		t.Fatal("the pieces do not join to the answer")
	}
	for _, size := range []int{0, ChunkBytes} {
		whole, err := AnswerEvents(device, 7, orderSigner, orderEvent, reply.PublicKey(), bytes.Repeat([]byte("x"), size))
		if index, count, ok := Chunk(whole[0]); err != nil || len(whole) != 1 || whole[0].Tag("chunk") != nil || index != 0 || count != 1 || !ok {
			t.Fatalf("%d bytes: %d events, %v", size, len(whole), err)
		}
	}
}

func TestChunkRefusesABadTag(t *testing.T) {
	for _, tag := range [][]string{{"chunk"}, {"chunk", "0"}, {"chunk", "x", "2"}, {"chunk", "2", "2"}, {"chunk", "-1", "2"}, {"chunk", "0", "65"}} {
		if _, _, ok := Chunk(Event{Tags: [][]string{tag}}); ok {
			t.Fatalf("%v taken", tag)
		}
	}
	if index, count, ok := Chunk(Event{Tags: [][]string{{"chunk", "63", "64"}}}); index != 63 || count != MaxChunks || !ok {
		t.Fatalf("the last of MaxChunks: %d of %d, %v", index, count, ok)
	}
}

func mustNostrKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	key, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mustX25519(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
