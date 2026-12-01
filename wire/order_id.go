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

var IDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

var NamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// AgentPattern is the issuer's AGENT_PATTERN: sub is "<rule sub>_<agent>", and a rule's sub has no "_" and at most
// 40 characters, so sub stays a wire name and splits one way.
var AgentPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,23}$`)

var orderFields = []string{"v", "typ", "order_id", "host", "kind", "args", "issued_at", "reply_x25519"}

var errAmbiguousPayload = errors.New("a key is repeated, or differs from another key only by case")

type PeekedOrder struct {
	ID       string
	Kind     string
	Reply    string
	IssuedAt float64
}

const maxKindBytes = 64

// PeekOrder reads an order before its signature is checked. Keys that repeat or differ only by case give no id,
// since encoding/json would read another id than a sender; nor may an unchecked kind or reply key size what is written.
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
		key, _ := token.(string)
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

// foldKey(a) == foldKey(b) exactly when strings.EqualFold(a, b), the match encoding/json uses for keys.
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
