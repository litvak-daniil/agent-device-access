package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// TestABundleCannotNameAPathOutsideTheStore: a user name comes from the bundle, which nobody but the owner signed and
// the user does not check against the owner key; a name with "/" or ".." is refused before anything is written.
func TestABundleCannotNameAPathOutsideTheStore(t *testing.T) {
	store := fileStore{dir: t.TempDir()}
	_, ownerKey, _ := ed25519.GenerateKey(rand.Reader)
	senderPub, sender, _ := ed25519.GenerateKey(rand.Reader)
	for _, name := range []string{"../../.ssh/authorized_keys", "a/b", "..", "a\nb"} {
		pass, _ := wire.Sign(ownerKey, wire.Token{V: wire.Version, Typ: "token", Sub: name, SenderKey: wire.B64(senderPub), Jti: strings.Repeat("d", 32)})
		if _, err := identityFrom(name, wire.B64(sender.Seed()), pass, "the bundle"); err == nil {
			t.Fatalf("the name %q was taken", name)
		}
		if err := store.Write(senderAccount(name), "x"); err == nil {
			t.Fatalf("the store wrote an item named %q", name)
		}
	}
	pass, _ := wire.Sign(ownerKey, wire.Token{V: wire.Version, Typ: "token", Sub: "eve", SenderKey: wire.B64(senderPub)})
	if _, err := identityFrom("eve", wire.B64(sender.Seed()), pass+"\nssh-ed25519 AAAA", "the bundle"); err == nil {
		t.Fatal("a pass with a line after it was taken")
	}
}
