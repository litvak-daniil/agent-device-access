package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// pythonBlob signs a payload the way the Python CLI of 16b7710 did: b64 of json.dumps with its default separators.
func pythonBlob(key ed25519.PrivateKey, payload string) string {
	part := wire.B64([]byte(payload))
	return part + "." + wire.B64(ed25519.Sign(key, []byte(part)))
}

// TestTheStoreReadsWhatThePythonCLIOf16b7710Wrote: an owner who used the Python CLI of 16b7710 keeps his items; these
// are its exact encodings, read through the code paths that use them.
func TestTheStoreReadsWhatThePythonCLIOf16b7710Wrote(t *testing.T) {
	store := fileStore{dir: t.TempDir()}
	_, ownerKey, _ := ed25519.GenerateKey(rand.Reader)
	senderPub, sender, _ := ed25519.GenerateKey(rand.Reader)
	invitePub, _, _ := ed25519.GenerateKey(rand.Reader)
	nodePub, _, _ := ed25519.GenerateKey(rand.Reader)
	jti := strings.Repeat("c", 32)
	pass := pythonBlob(ownerKey, fmt.Sprintf(`{"v": 3, "typ": "token", "sub": "claude", "sender_key": "%s", "hosts": [{"name": "jetson-1", "key": "%s"}], "kinds": ["info", "exec"], "exp": %d.25, "jti": "%s"}`,
		wire.B64(senderPub), wire.B64(nodePub), time.Now().Add(time.Hour).Unix(), jti))
	items := map[string]string{
		ownerKeyAccount:           wire.B64(ownerKey.Seed()),
		senderAccount("claude"):   wire.B64(sender.Seed()) + ":" + pass,
		inviteAccount("jetson-1"): fmt.Sprintf("%s:%d", wire.B64(invitePub), time.Now().Add(time.Hour).Unix()),
		revocationsAccount:        "eyJyZXZfc2VxIjoyLCJ0aW1lc3RhbXBfdXMiOjE3OTUxODc4MTE1MDAyNDYsInJldm9rZWQiOnsiYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEiOjE3OTUyNjgwMDAuMjV9fQ",
		passesAccount:             "eyJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYiI6MTc5NTI2ODAwMC41fQ",
	}
	for account, value := range items {
		if err := store.Write(account, value); err != nil {
			t.Fatal(err)
		}
	}
	o := &owner{store: store}
	if key, err := (&localMode{store: store}).key(); err != nil || !key.Equal(ownerKey) {
		t.Fatalf("owner-key: %v", err)
	}
	if key, err := o.openInvite("jetson-1"); err != nil || !key.Equal(invitePub) {
		t.Fatalf("invite: %v", err)
	}
	id, err := loadIdentity(store, "claude")
	if err != nil || id.token.Jti != jti || len(id.token.Hosts) != 1 || id.token.Hosts[0].Key != wire.B64(nodePub) || !id.key.Equal(sender) {
		t.Fatalf("sender:claude: %+v %v", id.token, err)
	}
	state, err := readJSON[revocations](store, revocationsAccount)
	if err != nil || state.RevSeq != 2 || state.TimestampUs != 1795187811500246 || state.Revoked[strings.Repeat("a", 32)] != 1795268000.25 {
		t.Fatalf("revocations %+v %v", state, err)
	}
	passes, err := readJSON[map[string]float64](store, passesAccount)
	if err != nil || passes[strings.Repeat("b", 32)] != 1795268000.5 {
		t.Fatalf("passes %+v %v", passes, err)
	}
}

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
