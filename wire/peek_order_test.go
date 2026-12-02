package wire

import (
	"strings"
	"testing"
)

const (
	testID  = "0123456789abcdef0123456789abcdef"
	otherID = "fedcba9876543210fedcba9876543210"
	rest    = `"sub":"alice","host":"box","host_key":"k","args":{"text":"hi"},"issued_at":1800000000,"exp":1800000300`
)

func payloadBlob(payload string) string { return B64([]byte(payload)) + ".sig" }

func TestPeekOrderReadsIDAndKind(t *testing.T) {
	id, kind, ok := PeekOrder(payloadBlob(`{"v":4,"typ":"order","order_id":"` + testID + `","kind":"echo",` + rest + `}`))
	if !ok || id != testID || kind != "echo" {
		t.Fatalf("id %q kind %q ok %v", id, kind, ok)
	}
	if _, _, ok := PeekOrder(payloadBlob(`{"order_id":"` + testID + `","kind":"echo","extra":1}`)); !ok {
		t.Fatal("an unknown key refused the order at check 0")
	}
}

func TestPeekOrderRefusesWithoutAnID(t *testing.T) {
	kind := `"kind":"echo",`
	for name, payload := range map[string]string{
		"id with a percent escape":        `{"order_id":"%zz",` + kind + rest + `}`,
		"id with a newline":               `{"order_id":"a\nb",` + kind + rest + `}`,
		"id in upper case":                `{"order_id":"` + strings.ToUpper(testID) + `",` + kind + rest + `}`,
		"id one character short":          `{"order_id":"` + testID[1:] + `",` + kind + rest + `}`,
		"id a number":                     `{"order_id":5,` + kind + rest + `}`,
		"no id":                           `{` + kind + rest + `}`,
		"ORDER_ID next to order_id":       `{"order_id":"` + testID + `","ORDER_ID":"a\nFORGED",` + kind + rest + `}`,
		"Order_Id next to order_id":       `{"order_id":"` + testID + `","Order_Id":"` + otherID + `",` + kind + rest + `}`,
		"order_id twice":                  `{"order_id":"` + testID + `","order_id":"` + otherID + `",` + kind + rest + `}`,
		"kind twice":                      `{"order_id":"` + testID + `","kind":"echo","kind":"exec",` + rest + `}`,
		"an unknown key twice":            `{"order_id":"` + testID + `","x":1,"X":2,` + kind + rest + `}`,
		"kind spelled with a Kelvin sign": `{"order_id":"` + testID + `","Kind":"exec",` + rest + `}`,
		"not an object":                   `["order_id"]`,
		"data after the object":           `{"order_id":"` + testID + `",` + kind + rest + `}{}`,
		"cut":                             `{"order_id":"` + testID + `",` + kind,
	} {
		if id, _, ok := PeekOrder(payloadBlob(payload)); ok || id != "" {
			t.Errorf("%s: id %q ok %v; want no id", name, id, ok)
		}
	}
	if id, _, ok := PeekOrder("not b64!.sig"); ok || id != "" {
		t.Errorf("a payload not in b64: id %q ok %v", id, ok)
	}
}

func TestPeekOrderKeepsTheIDWhenOnlyTheKindIsBad(t *testing.T) {
	for name, kind := range map[string]string{
		"no kind":              ``,
		"an empty kind":        `"kind":"",`,
		"a kind of 65 bytes":   `"kind":"` + strings.Repeat("k", 65) + `",`,
		"a kind that is a num": `"kind":5,`,
	} {
		id, _, ok := PeekOrder(payloadBlob(`{"order_id":"` + testID + `",` + kind + rest + `}`))
		if ok || id != testID {
			t.Errorf("%s: id %q ok %v; want the id and a refusal", name, id, ok)
		}
	}
	if _, kind, ok := PeekOrder(payloadBlob(`{"order_id":"` + testID + `","kind":"` + strings.Repeat("k", 64) + `",` + rest + `}`)); !ok || len(kind) != 64 {
		t.Error("a kind of 64 bytes was refused")
	}
}
