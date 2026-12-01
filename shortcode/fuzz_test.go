package shortcode

import (
	"crypto/ed25519"
	"testing"

	"github.com/litvak-daniil/agent-device-access/wire"
)

func FuzzParse(f *testing.F) {
	f.Add("K7QM-3XRA-9TPW")
	f.Add("k7qm 3xra 9tpw")
	f.Add("")
	f.Add("IIII-LLLL-OOOO")
	f.Fuzz(func(t *testing.T, text string) {
		code, err := Parse(text)
		if err != nil {
			return
		}
		again, err := Parse(code.String())
		if err != nil || again.Canonical() != code.Canonical() {
			t.Fatalf("%q parsed to %q, which reads back as %q (%v)", text, code.String(), again.Canonical(), err)
		}
	})
}

func FuzzOpen(f *testing.F) {
	code, err := Parse("K7QM-3XRA-9TPW")
	if err != nil {
		f.Fatal(err)
	}
	_, owner, _ := ed25519.GenerateKey(nil)
	blob, err := wire.Sign(owner, wire.Invite{V: wire.Version, Typ: "invite", Name: "box", OwnerKey: wire.B64(owner.Public().(ed25519.PublicKey))})
	if err != nil {
		f.Fatal(err)
	}
	sealed, err := code.Seal(blob)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sealed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = code.Open(data)
	})
}
