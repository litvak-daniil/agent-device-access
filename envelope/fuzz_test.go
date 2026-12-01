package envelope

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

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
