package wire

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

func FuzzOpenAndPeek(f *testing.F) {
	key := testKey(9)
	signed, err := Sign(key, Order{V: Version, Typ: "order", OrderID: testID, Kind: "echo"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(signed)
	f.Add("")
	f.Add(".")
	f.Add("e30.AAAA")
	p, _, _ := strings.Cut(signed, ".")
	f.Add(p + "." + B64(make([]byte, ed25519.SignatureSize)))
	pub := key.Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, blob string) {
		if _, err := OpenOrder(pub, blob); err == nil {
			payload, sigText, _ := strings.Cut(blob, ".")
			sig, err := Unb64(sigText)
			if err != nil || !ed25519.Verify(pub, []byte(payload), sig) {
				t.Fatalf("OpenOrder accepted %q, whose signature does not verify", blob)
			}
		}
		var anything map[string]any
		_ = Peek(blob, &anything)
		_, _ = OpenInvite(blob, testNow)
		if id, _, ok := PeekOrder(blob); (ok || id != "") && !IDPattern.MatchString(id) {
			t.Fatalf("PeekOrder gave the id %q", id)
		}
	})
}
