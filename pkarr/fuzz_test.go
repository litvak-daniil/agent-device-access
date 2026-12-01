package pkarr

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func FuzzOpen(f *testing.F) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	signed, err := Sign(key, 1_700_000_000_000_000, []byte("\x00\x00\x81\x80\x00\x00\x00\x01\x00\x00\x00\x00"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(signed.Payload())
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xff}, MaxPayloadBytes+1))
	pub := key.Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, payload []byte) {
		packet, err := Open(pub, payload)
		if err != nil {
			return
		}
		if !ed25519.Verify(pub, signable(packet.Timestamp, packet.V), packet.Sig) {
			t.Fatalf("Open accepted a packet whose signature does not verify: %x", payload)
		}
		if !bytes.Equal(packet.Payload(), payload) {
			t.Fatalf("an accepted payload does not encode back to itself: %x", payload)
		}
	})
}

func FuzzZDecodeKey(f *testing.F) {
	f.Add("o4dksfbqk85ogzdb5osziw6befigbuxmuxkuxq8434q89uj56uyy")
	f.Add("")
	f.Add("0lv2")
	f.Fuzz(func(t *testing.T, text string) {
		key, err := ZDecodeKey(text)
		if err == nil && len(key) != ed25519.PublicKeySize {
			t.Fatalf("%q decoded to %d bytes", text, len(key))
		}
	})
}
