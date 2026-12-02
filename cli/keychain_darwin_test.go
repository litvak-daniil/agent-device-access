//go:build darwin

package cli

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
)

func TestTheKeychainStoreKeepsReplacesAndDeletes(t *testing.T) {
	raw := make([]byte, 4)
	_, _ = rand.Read(raw)
	store := keychain{service: "device-access-test-" + hex.EncodeToString(raw)}
	accounts := []string{linkAccount, sessionAccount}
	t.Cleanup(func() {
		for _, account := range accounts {
			_ = store.Delete(account)
		}
	})
	if _, found, err := store.Read(linkAccount); found || err != nil {
		t.Fatalf("a fresh service holds an item: %v", err)
	}
	for _, value := range []string{"first-value", "second-value"} {
		if err := store.Write(linkAccount, value); err != nil {
			t.Fatal(err)
		}
		if got, found, err := store.Read(linkAccount); !found || got != value || err != nil {
			t.Fatalf("read %q %v %v", got, found, err)
		}
	}
	if err := store.Write(sessionAccount, strings.Repeat("a", 4000)); err == nil || !strings.Contains(err.Error(), "over 4000") {
		t.Fatalf("a value too long for one security -i line: %v", err)
	}
	if err := store.Write(linkAccount, "has space"); err == nil {
		t.Fatal("a value security -i would split was taken")
	}
	if err := store.Delete(linkAccount); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := store.Read(linkAccount); found {
		t.Fatal("the item is still there after Delete")
	}
}
