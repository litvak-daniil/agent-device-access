package cli

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func storeFiles(t *testing.T, store fileStore) []string {
	t.Helper()
	entries, err := os.ReadDir(store.dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, entry := range entries {
		files = append(files, entry.Name())
	}
	return files
}

// keepOwnersBundle keeps a bundle of another key, which logout must leave alone.
func keepOwnersBundle(t *testing.T) {
	t.Helper()
	code, bundle, stderr := runMain("pass", "bob", "--devices", "jetson-1", "--kinds", "info")
	if code != 0 {
		t.Fatalf("pass bob exit %d: %s", code, stderr)
	}
	if code, _, stderr := runMain("use", strings.TrimSpace(bundle)); code != 0 {
		t.Fatalf("use exit %d: %s", code, stderr)
	}
}

func stayValidLine(latest float64, jtis ...string) string {
	slices.Sort(jtis)
	return "the passes this machine held stay valid until " + passExpiry(latest) +
		" at the latest; if a key may have leaked, ask the owner to revoke them: " + strings.Join(jtis, ", ")
}

func TestLogoutDeletesThisMachinesPassesAndKeysWithoutAskingTheIssuer(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	if code, _, stderr := runMain("info", "jetson-1"); code != 0 || !strings.Contains(stderr, "device-access: got a pass of anna by your rule") {
		t.Fatalf("info exit %d: %s", code, stderr)
	}
	renewed, err := loadIdentity(store, "anna")
	if err != nil || renewed.token.Jti == old.token.Jti {
		t.Fatalf("the renewed pass %+v %v", renewed.token, err)
	}
	claude := requestGranted(t, f, store, 0, "jetson-1", "--agent", "claude")
	keepOwnersBundle(t)
	calls := len(issuerCalls(f))

	code, stdout, stderr := runMain("logout")
	if code != 0 || stdout != "" {
		t.Fatalf("logout exit %d: %q %s", code, stdout, stderr)
	}
	if got := issuerCalls(f); len(got) != calls {
		t.Fatalf("logout called the issuer: %v", got[calls:])
	}
	latest := max(old.token.Exp, renewed.token.Exp, claude.token.Exp)
	for _, line := range []string{
		"deleted the passes of anna, anna_claude from " + store.dir,
		"deleted request-key, request-key:claude from " + store.dir + ": the next pass is for a new key",
		"deleted the issuer session from " + store.dir + " (Supabase Auth ends it only when its tokens expire)",
		stayValidLine(latest, old.token.Jti, renewed.token.Jti, claude.token.Jti),
	} {
		if !strings.Contains(stderr, line) {
			t.Errorf("stderr lacks %q:\n%s", line, stderr)
		}
	}
	if files, want := storeFiles(t, store), []string{"default-sender", "sender_bob"}; !slices.Equal(files, want) {
		t.Fatalf("the store holds %v, want %v", files, want)
	}
	if name, _, _ := store.Read(defaultSenderAccount); name != "bob" {
		t.Fatalf("the default user is %q", name)
	}
	f.loggedIn(t, store)
	if next := requestGranted(t, f, store, 0, "jetson-1"); next.token.SenderKey == renewed.token.SenderKey {
		t.Fatalf("the next pass of anna is for the old key %s", next.token.SenderKey)
	}
	if next := requestGranted(t, f, store, 0, "jetson-1", "--agent", "claude"); next.token.SenderKey == claude.token.SenderKey {
		t.Fatalf("the next pass of anna_claude is for the old key %s", next.token.SenderKey)
	}
}

func TestLogoutDeletesTheKeyOfAnAgentAnOlderCLIDidNotList(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	requestGranted(t, f, store, 0, "jetson-1", "--agent", "claude")
	if err := store.Delete(requestAgentsAccount); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runMain("logout"); code != 0 || !strings.Contains(stderr, "deleted request-key, request-key:claude from ") {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	if files := storeFiles(t, store); len(files) != 0 {
		t.Fatalf("the store holds %v", files)
	}
}

func TestLogoutFindsAnAgentWhosePassesAllExpired(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	requestGranted(t, f, store, 0, "jetson-1", "--agent", "claude")
	requestGranted(t, f, store, 0, "jetson-1")
	// As after its passes expired: issuer-passes no longer lists anna_claude, and default-sender names anna.
	held, err := readJSON[map[string]issuedPass](store, issuerPassesAccount)
	if err != nil {
		t.Fatal(err)
	}
	maps.DeleteFunc(held, func(_ string, pass issuedPass) bool { return pass.Sub == "anna_claude" })
	if err := writeJSON(store, issuerPassesAccount, held); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runMain("logout"); code != 0 || !strings.Contains(stderr, "deleted the passes of anna, anna_claude from ") {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	if files := storeFiles(t, store); len(files) != 0 {
		t.Fatalf("the store holds %v", files)
	}
}

func TestLogoutWorksWithTheIssuerDown(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	id := requestGranted(t, f, store, 0, "jetson-1")
	t.Setenv(issuerEnv, downIssuerURL(t))
	if code, _, stderr := runMain("logout"); code != 0 || !strings.Contains(stderr, stayValidLine(id.token.Exp, id.token.Jti)) {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	if files := storeFiles(t, store); len(files) != 0 {
		t.Fatalf("the store holds %v", files)
	}
}

func TestLogoutWithoutPassesDeletesTheKeyAndTheSession(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	if code, _, stderr := runMain("request", "jetson-1"); code != 1 || !strings.Contains(stderr, fakeNoRule) {
		t.Fatalf("request exit %d: %s", code, stderr)
	}
	keepOwnersBundle(t)
	code, stdout, stderr := runMain("logout")
	want := "deleted request-key from " + store.dir + ": the next pass is for a new key\n" +
		"deleted the issuer session from " + store.dir + " (Supabase Auth ends it only when its tokens expire)\n"
	if code != 0 || stdout != "" || stderr != want {
		t.Fatalf("logout exit %d: %q %q, want %q", code, stdout, stderr, want)
	}
	if files, want := storeFiles(t, store), []string{"default-sender", "sender_bob"}; !slices.Equal(files, want) {
		t.Fatalf("the store holds %v, want %v", files, want)
	}
}

func TestLogoutFindsAPassKeptBeforeIssuerPassesExisted(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	id := requestGranted(t, f, store, 0, "jetson-1")
	if err := store.Delete(issuerPassesAccount); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runMain("logout")
	note := store.dir + " holds no issuer-passes, so a device-access that did not list its passes kept it: logout knows the passes of anna only"
	if code != 0 || !strings.Contains(stderr, stayValidLine(id.token.Exp, id.token.Jti)) || !strings.Contains(stderr, note) {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	if files := storeFiles(t, store); len(files) != 0 {
		t.Fatalf("the store holds %v", files)
	}
}

func TestARenewalListsThePassItReplaces(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, 13*time.Hour, "jetson-1")
	if err := store.Delete(issuerPassesAccount); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runMain("info", "jetson-1"); code != 0 || !strings.Contains(stderr, "device-access: got a pass of anna by your rule") {
		t.Fatalf("info exit %d: %s", code, stderr)
	}
	renewed, err := loadIdentity(store, "anna")
	if err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runMain("logout")
	if code != 0 || strings.Contains(stderr, "holds no issuer-passes") ||
		!strings.Contains(stderr, stayValidLine(max(old.token.Exp, renewed.token.Exp), old.token.Jti, renewed.token.Jti)) {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
}

// deleteRefused fails one Delete, as a locked Keychain does.
type deleteRefused struct {
	fileStore
	account string
}

func (s deleteRefused) Delete(account string) error {
	if account == s.account {
		return fmt.Errorf("security could not delete device-access/%s (exit 51)", account)
	}
	return s.fileStore.Delete(account)
}

func TestALogoutWhoseDeleteFailsKeepsTheListForTheNextLogout(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	requestGranted(t, f, store, 0, "jetson-1")
	iss, err := openIssuer(store)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err = logout(deleteRefused{fileStore: store, account: senderAccount("anna")}, iss, &output{stdout: &stdout, stderr: &stderr})
	if want := "security could not delete device-access/sender:anna (exit 51)"; err == nil || err.Error() != want {
		t.Fatalf("logout: %v, want %q", err, want)
	}
	if files := storeFiles(t, store); !slices.Contains(files, "issuer-passes") || !slices.Contains(files, "sender_anna") {
		t.Fatalf("the store holds %v: the list went before the pass", files)
	}
	if code, _, stderr := runMain("logout"); code != 0 {
		t.Fatalf("logout again exit %d: %s", code, stderr)
	}
	if files := storeFiles(t, store); len(files) != 0 {
		t.Fatalf("the store holds %v after the second logout", files)
	}
}

// The agent's key, unlisted by an older CLI, is found through its renewal item; a logout that fails after deleting
// that item must leave the merged list behind.
func TestALogoutThatFailsMidwayLeavesEveryKeyForTheNextOne(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	requestGranted(t, f, store, 0, "jetson-1", "--agent", "claude")
	if err := store.Delete(requestAgentsAccount); err != nil {
		t.Fatal(err)
	}
	iss, err := openIssuer(store)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := logout(deleteRefused{fileStore: store, account: requestKeyAccount("")}, iss, &output{stdout: &stdout, stderr: &stderr}); err == nil {
		t.Fatal("logout did not fail")
	}
	if code, _, stderr := runMain("logout"); code != 0 {
		t.Fatalf("logout again exit %d: %s", code, stderr)
	}
	if files := storeFiles(t, store); len(files) != 0 {
		t.Fatalf("the store holds %v after the second logout", files)
	}
}
