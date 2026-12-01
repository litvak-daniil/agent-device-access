package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode"
)

// IDPattern is an order id or a token id (CONTRACT.md, "Encoding" 3).
var IDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// NamePattern is a node or sender name (CONTRACT.md, "Encoding" 3).
var NamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// AgentPattern is the issuer's (supabase/functions/issuer/lib.ts AGENT_PATTERN): the pass's sub is "<rule sub>_<agent>",
// a rule's sub has no "_" and at most 40 characters, so the sub stays a wire name and splits one way.
var AgentPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,23}$`)

// orderFields are the keys of an order payload (CONTRACT.md, "Payloads" 2).
var orderFields = []string{"v", "typ", "order_id", "host", "kind", "args", "issued_at", "reply_x25519"}

var errAmbiguousPayload = errors.New("a key is repeated, or differs from another key only by case")

// PeekedOrder is what the node reads from an order payload before any signature is checked: the id that names the
// order in its store, the kind for the journal, the key the channel seals the answer to (an order without one could run, and its answer could never be sent), and the issue time, which the
// channel reads only for a repeat (a byte-identical copy of an order whose signature checked; 0 when not a number).
type PeekedOrder struct {
	ID       string
	Kind     string
	Reply    string
	IssuedAt float64
}

// maxKindBytes bounds the kind read before any check (a kind is a short word, Kinds).
const maxKindBytes = 64

// PeekOrder reads the id, the kind and the reply key of an order without checking its signature. A sender and any
// other reader take the exact key "order_id", while encoding/json also takes a key that differs only by case and
// keeps the last of repeated keys: a payload with such keys could name one id to them and another to the node, so it
// has no id here, and neither has a payload whose id is not 32 lowercase hex characters. The kind goes into the log,
// the journal and answers.jsonl and the reply key into answers.jsonl before any signature is checked, so a payload
// whose kind is not a string of 1-64 bytes, or whose reply_x25519 is missing or is not b64 of 32 bytes, has no id
// either: an unchecked payload must not choose the size of what the node writes.
func PeekOrder(blob string) (PeekedOrder, bool) {
	p, _, _ := strings.Cut(blob, ".")
	raw, err := Unb64(p)
	if err != nil {
		return PeekedOrder{}, false
	}
	members, err := strictObject(raw, orderFields)
	if err != nil {
		return PeekedOrder{}, false
	}
	var peeked PeekedOrder
	if json.Unmarshal(members["order_id"], &peeked.ID) != nil || !IDPattern.MatchString(peeked.ID) {
		return PeekedOrder{}, false
	}
	if json.Unmarshal(members["kind"], &peeked.Kind) != nil || len(peeked.Kind) == 0 || len(peeked.Kind) > maxKindBytes {
		return PeekedOrder{}, false
	}
	if json.Unmarshal(members["reply_x25519"], &peeked.Reply) != nil { // a missing key unmarshals to an error too
		return PeekedOrder{}, false
	}
	if key, err := Unb64(peeked.Reply); err != nil || len(key) != 32 {
		return PeekedOrder{}, false
	}
	_ = json.Unmarshal(members["issued_at"], &peeked.IssuedAt)
	return peeked, true
}

// strictObject decodes one JSON object into its members. It refuses a key given twice and a key that equals
// another key, or one of known, under the case folding encoding/json applies without being identical to it.
func strictObject(raw []byte, known []string) (map[string]json.RawMessage, error) {
	knownFolded := map[string]string{}
	for _, key := range known {
		knownFolded[foldKey(key)] = key
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	members := map[string]json.RawMessage{}
	seenFolded := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, _ := token.(string) // inside an object the decoder returns each key as a string
		folded := foldKey(key)
		if field, isKnown := knownFolded[folded]; seenFolded[folded] || (isKnown && field != key) {
			return nil, errAmbiguousPayload
		}
		seenFolded[folded] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		members[key] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, errors.New("not a JSON object")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON object")
	}
	return members, nil
}

// foldKey maps each rune to the least rune of its simple case-folding orbit, so foldKey(a) == foldKey(b) exactly
// when strings.EqualFold(a, b), the comparison encoding/json uses to match keys to fields.
func foldKey(key string) string {
	var folded strings.Builder
	for _, r := range key {
		least := r
		for other := unicode.SimpleFold(r); other != r; other = unicode.SimpleFold(other) {
			least = min(least, other)
		}
		folded.WriteRune(least)
	}
	return folded.String()
}
