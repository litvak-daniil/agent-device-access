package records

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/litvak-daniil/agent-device-access/pkarr"
)

// FuzzParse signs any v with the key, as a hostile owner of a board key could, and reads it as each record kind: the
// DNS reading and the field checks must give a record or an error, never a panic.
func FuzzParse(f *testing.F) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	for _, entries := range [][]string{OwnerEntries(3, []string{"0123456789abcdef0123456789abcdef"}), EnrollmentEntries("box", pub)} {
		v, err := pkarr.BuildRecord(pub, entries)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(v)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, v []byte) {
		packet, err := pkarr.Sign(key, 1_700_000_000_000_000, v)
		if err != nil {
			return
		}
		_, _ = ParseDevice(pub, packet)
		_, _ = ParseOwner(pub, packet)
		_, _ = ParseEnrollment(pub, packet)
		_, _ = ParseShortInvite(pub, packet)
	})
}
