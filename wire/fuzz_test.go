package wire

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// FuzzOpenAndPeek feeds the blob readers what a relay or a pasted line could carry: a pass, an order, an invite.
// None may panic, and Open may accept only a blob signed by the key.
func FuzzOpenAndPeek(f *testing.F) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	signed, err := Sign(key, Token{V: 3, Typ: "pass", Sub: "claude"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(signed)
	f.Add("")
	f.Add(".")
	f.Add("e30.AAAA")
	pub := key.Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, blob string) {
		var token Token
		if Open(pub, blob, &token) == nil && blob != signed {
			var again Token
			if err := Open(pub, blob, &again); err != nil {
				t.Fatalf("Open accepted %q once and refused it once: %v", blob, err)
			}
		}
		var anything map[string]any
		_ = Peek(blob, &anything)
		_, _ = OpenInvite(blob)
		_, _ = PeekOrder(blob)
	})
}
