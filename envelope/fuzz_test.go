package envelope

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

// FuzzOpen: what a relay delivers is opened with the device's key; any bytes give the plaintext or an error.
func FuzzOpen(f *testing.F) {
	own, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	sealed, err := Seal(own.PublicKey(), []byte("order"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sealed)
	f.Add([]byte{})
	f.Add(make([]byte, Overhead))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Open(own, data)
	})
}
