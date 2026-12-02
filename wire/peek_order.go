package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
)

var orderFields = []string{"v", "typ", "order_id", "sub", "host", "host_key", "kind", "args", "issued_at", "exp"}

const maxKindBytes = 64

// PeekOrder is Node check 0, on an order whose signature is not checked yet: the payload is one JSON object with no
// key twice, order_id is 32 lowercase hex characters and kind a string of 1-64 bytes. Two keys encoding/json would
// read as one (they differ only by case) count as one key twice, since it would read another id than this check.
// id is the order id whenever the id itself was readable, so that a refusal can carry it; ok is false when a check
// failed.
func PeekOrder(blob string) (id, kind string, ok bool) {
	p, _, _ := strings.Cut(blob, ".")
	raw, err := Unb64(p)
	if err != nil {
		return "", "", false
	}
	members, err := strictObject(raw, orderFields)
	if err != nil {
		return "", "", false
	}
	if json.Unmarshal(members["order_id"], &id) != nil || !IDPattern.MatchString(id) {
		return "", "", false
	}
	if json.Unmarshal(members["kind"], &kind) != nil || len(kind) == 0 || len(kind) > maxKindBytes {
		return id, "", false
	}
	return id, kind, true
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
			return nil, errors.New("a key is repeated, or differs from another key only by case")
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
