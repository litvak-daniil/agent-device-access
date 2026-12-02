package cli

import (
	"bytes"
	"fmt"
	"net/http"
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

func releasedJtis(f *fakeIssuer) []string {
	var released []string
	f.with(func() { released = slices.Clone(f.released) })
	return released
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

func releasedLine(id identity) string {
	return "released " + id.token.Jti + ", a pass of " + id.name + " this machine held: it no longer counts toward your live passes (valid until " + passExpiry(id.token.Exp) + ")"
}

func TestLogoutReleasesEveryPassThisMachineGotThenDeletesThem(t *testing.T) {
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

	code, stdout, stderr := runMain("logout")
	if code != 0 || stdout != "" {
		t.Fatalf("logout exit %d: %q %s", code, stdout, stderr)
	}
	want := []string{old.token.Jti, renewed.token.Jti, claude.token.Jti}
	slices.Sort(want)
	if got := releasedJtis(f); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Fatalf("POST /release for %v, want %v", got, want)
	}
	if calls := issuerCalls(f); slices.Contains(calls, "POST /functions/v1/issuer/revoke") {
		t.Fatalf("logout revoked: %v", calls)
	}
	for _, id := range []identity{old, renewed, claude} {
		if line := releasedLine(id); !strings.Contains(stderr, line) {
			t.Errorf("stderr lacks %q:\n%s", line, stderr)
		}
	}
	for _, line := range []string{
		"deleted the passes of anna, anna_claude from " + store.dir,
		"deleted request-key, request-key:claude from " + store.dir + ": the next pass is for a new key",
		"deleted the issuer session from " + store.dir + " (Supabase Auth ends it only when its tokens expire)",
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

func TestLogoutThatCannotReleaseStillDeletesAndSaysUntilWhen(t *testing.T) {
	for _, c := range []struct {
		name string
		fail func(t *testing.T, f *fakeIssuer) (why string)
	}{
		{"the issuer is down", func(t *testing.T, _ *fakeIssuer) string {
			down := downIssuerURL(t)
			t.Setenv(issuerEnv, down)
			return `Post "` + down + `/functions/v1/issuer/release": dial tcp ` + strings.TrimPrefix(down, "http://") + ": " + refusal(t, down)
		}},
		{"a function without the route", func(_ *testing.T, f *fakeIssuer) string {
			f.with(func() { f.releaseStatus = http.StatusNotFound })
			return "the issuer answered 404 to POST /release: no route /release; the routes are /owner-key /me /pass /revoke"
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, store := newIssuerTest(t)
			f.loggedIn(t, store)
			f.with(func() { f.devices["jetson-1"] = randomKey() })
			id := requestGranted(t, f, store, 0, "jetson-1")
			why := c.fail(t, f)
			code, _, stderr := runMain("logout")
			line := "the issuer did not release " + id.token.Jti + " of anna (" + why + "): it stays valid until " + passExpiry(id.token.Exp) + " and counts toward your live passes until then\n"
			if code != 0 || !strings.HasPrefix(stderr, line) || !strings.Contains(stderr, "deleted the issuer session from "+store.dir) {
				t.Fatalf("logout exit %d, want 0 with %q:\n%s", code, line, stderr)
			}
			if files := storeFiles(t, store); len(files) != 0 {
				t.Fatalf("the store holds %v, want nothing", files)
			}
		})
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
	if got := releasedJtis(f); len(got) != 0 {
		t.Fatalf("logout released %v", got)
	}
	if files, want := storeFiles(t, store), []string{"default-sender", "sender_bob"}; !slices.Equal(files, want) {
		t.Fatalf("the store holds %v, want %v", files, want)
	}
}

func TestLogoutReleasesAPassKeptBeforeIssuerPassesExisted(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	id := requestGranted(t, f, store, 0, "jetson-1")
	if err := store.Delete(issuerPassesAccount); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runMain("logout")
	note := store.dir + " holds no issuer-passes, so a device-access that did not list its passes kept it: logout knows the passes of anna only"
	if code != 0 || !strings.Contains(stderr, releasedLine(id)) || !strings.Contains(stderr, note) {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	if got := releasedJtis(f); !slices.Equal(got, []string{id.token.Jti}) {
		t.Fatalf("POST /release for %v", got)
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
	if code != 0 || strings.Contains(stderr, "holds no issuer-passes") {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	want := []string{old.token.Jti, renewed.token.Jti}
	slices.Sort(want)
	if got := releasedJtis(f); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Fatalf("POST /release for %v, want %v", got, want)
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
	id := requestGranted(t, f, store, 0, "jetson-1")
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
	if code, _, stderr := runMain("logout"); code != 0 || !strings.Contains(stderr, releasedLine(id)) {
		t.Fatalf("logout again exit %d: %s", code, stderr)
	}
	if files := storeFiles(t, store); len(files) != 0 {
		t.Fatalf("the store holds %v after the second logout", files)
	}
}
