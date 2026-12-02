package wire

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

func testKey(fill byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{fill}, ed25519.SeedSize))
}

func TestSignOpenAndPeek(t *testing.T) {
	key := testKey(1)
	pub := key.Public().(ed25519.PublicKey)
	blob, err := Sign(key, map[string]string{"a": "b"})
	if err != nil {
		t.Fatal(err)
	}
	p, sig, _ := strings.Cut(blob, ".")
	if raw, _ := Unb64(p); string(raw) != `{"a":"b"}` || !ed25519.Verify(pub, []byte(p), mustUnb64(t, sig)) {
		t.Fatalf("blob %q is not b64(payload).b64(signature over the ASCII of P)", blob)
	}
	var opened map[string]string
	if err := Open(pub, blob, &opened); err != nil || opened["a"] != "b" {
		t.Fatalf("open: %v %v", opened, err)
	}
	other := testKey(2).Public().(ed25519.PublicKey)
	edited := B64([]byte(`{"a":"c"}`)) + "." + sig
	for name, c := range map[string]struct {
		pub  ed25519.PublicKey
		blob string
	}{
		"another key":           {other, blob},
		"an edited payload":     {pub, edited},
		"no dot":                {pub, p},
		"two dots":              {pub, blob + ".x"},
		"a short signature":     {pub, p + "." + B64(make([]byte, 10))},
		"a signature not b64":   {pub, p + ".!!"},
		"an empty blob":         {pub, ""},
		"a signature of zeroes": {pub, p + "." + B64(make([]byte, ed25519.SignatureSize))},
	} {
		var out map[string]string
		if err := Open(c.pub, c.blob, &out); !errors.Is(err, ErrBadBlob) || out != nil {
			t.Errorf("%s: open gave %v, %v; want ErrBadBlob and nothing decoded", name, out, err)
		}
	}
	var peeked map[string]string
	if err := Peek(edited, &peeked); err != nil || peeked["a"] != "c" {
		t.Fatalf("peek reads without checking: %v %v", peeked, err)
	}
}

func TestPublicKeyAndSeedCheckTheirLength(t *testing.T) {
	key := testKey(3)
	if pub, err := PublicKey(B64(key.Public().(ed25519.PublicKey))); err != nil || !pub.Equal(key.Public()) {
		t.Fatalf("public key: %v", err)
	}
	if seed, err := Seed(" " + B64(key.Seed()) + "\n"); err != nil || !seed.Equal(key) {
		t.Fatalf("seed: %v", err)
	}
	for _, text := range []string{"", B64(make([]byte, 31)), B64(make([]byte, 33)), "not b64!"} {
		if _, err := PublicKey(text); err == nil {
			t.Errorf("public key %q taken", text)
		}
		if _, err := Seed(text); err == nil {
			t.Errorf("seed %q taken", text)
		}
	}
}

func mustUnb64(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := Unb64(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
