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

// logout against the fake issuer and the file store of newIssuerTest: the passes this machine got from the issuer are
// revoked, then the session and their items are deleted; what else the store holds stays.

// storeFiles is the file of every item in the store, sorted.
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

func revokedJtis(f *fakeIssuer) []string {
	var revoked []string
	f.with(func() { revoked = slices.Clone(f.revoked) })
	return revoked
}

// keepOwnersBundle has the owner sign a pass for bob and keeps it with `use`: a bundle of another key, which is not a
// pass this machine got from the issuer for its own key, so logout neither revokes nor deletes it.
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

// TestLogoutRevokesEveryPassThisMachineGotThenDeletesThem: the pass a renewal left valid, the renewed one and an
// agent's pass are revoked; the session, their sender and renewal items and issuer-passes are deleted; the request keys,
// a bundle kept with `use` and the default user it names stay.
func TestLogoutRevokesEveryPassThisMachineGotThenDeletesThem(t *testing.T) {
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
	if got := revokedJtis(f); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Fatalf("POST /revoke for %v, want %v", got, want)
	}
	for _, id := range []identity{old, renewed, claude} {
		line := "revoked " + id.token.Jti + ", a pass of " + id.name + " this machine held (valid until " + passExpiry(id.token.Exp) + ")"
		if !strings.Contains(stderr, line) {
			t.Errorf("stderr lacks %q:\n%s", line, stderr)
		}
	}
	for _, line := range []string{
		"deleted the passes of anna, anna_claude from " + store.dir,
		"deleted the issuer session from " + store.dir + " (Supabase Auth ends it only when its tokens expire)",
	} {
		if !strings.Contains(stderr, line) {
			t.Errorf("stderr lacks %q:\n%s", line, stderr)
		}
	}
	if files, want := storeFiles(t, store), []string{"default-sender", "request-key", "request-key_claude", "sender_bob"}; !slices.Equal(files, want) {
		t.Fatalf("the store holds %v, want %v", files, want)
	}
	if name, _, _ := store.Read(defaultSenderAccount); name != "bob" {
		t.Fatalf("the default user is %q", name)
	}
}

// TestLogoutThatCannotRevokeStillDeletesAndSaysWhatStaysLive: the places of the owner record for revokes are full
// (409), the issuer stored the revocation but did not publish it (502), the issuer is down: the session and the pass's
// items are deleted all the same, and the command exits 1 naming the jti, until when it stays valid, why, and how to
// revoke it.
func TestLogoutThatCannotRevokeStillDeletesAndSaysWhatStaysLive(t *testing.T) {
	for _, c := range []struct {
		name string
		fail func(t *testing.T, f *fakeIssuer) (why func(jti string) string)
	}{
		{"the users' list is full", func(_ *testing.T, f *fakeIssuer) func(string) string {
			f.with(func() { f.revokeStatus = http.StatusConflict })
			return func(string) string {
				return "the issuer answered 409 to POST /revoke: the owner record has no room for this revoke: 17 revoked passes would be listed, over the 16 a revoke may list"
			}
		}},
		{"stored but not published", func(_ *testing.T, f *fakeIssuer) func(string) string {
			f.with(func() { f.revokeStatus = http.StatusBadGateway })
			return func(jti string) string {
				return "the issuer stored the revocation but did not publish it: published but not read back: no gateway serves timestamp 1795187811500246; rev_seq 3 is stored: revoke " + jti + " again to publish it]52;c;x"
			}
		}},
		{"the issuer is down", func(t *testing.T, _ *fakeIssuer) func(string) string {
			down := downIssuerURL(t)
			t.Setenv(issuerEnv, down)
			return func(string) string {
				return `Post "` + down + `/functions/v1/issuer/revoke": dial tcp ` + strings.TrimPrefix(down, "http://") + ": " + refusal(t, down)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, store := newIssuerTest(t)
			f.loggedIn(t, store)
			f.with(func() { f.devices["jetson-1"] = randomKey() })
			id := requestGranted(t, f, store, 0, "jetson-1")
			why := c.fail(t, f)(id.token.Jti)
			code, _, stderr := runMain("logout")
			live := "device-access: " + notRevokedText(id, why) + "\n"
			if code != 1 || !strings.HasSuffix(stderr, live) || strings.Contains(stderr, "revoked "+id.token.Jti) || strings.ContainsAny(stderr, "\x1b\x07") {
				t.Fatalf("logout exit %d, want 1 with %q and %q:\n%q", code, live, why, stderr)
			}
			if !strings.Contains(stderr, "deleted the issuer session from "+store.dir) {
				t.Fatalf("logout did not say it deleted the session:\n%s", stderr)
			}
			if files := storeFiles(t, store); !slices.Equal(files, []string{"request-key"}) {
				t.Fatalf("the store holds %v, want only the request key", files)
			}
		})
	}
}

// TestLogoutWithoutPassesDeletesOnlyTheSessionAsBefore: no pass from the issuer here (a request the issuer refused, a
// bundle kept with `use`): nothing is revoked, the session alone goes, and logout says what it said before.
func TestLogoutWithoutPassesDeletesOnlyTheSessionAsBefore(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	if code, _, stderr := runMain("request", "jetson-1"); code != 1 || !strings.Contains(stderr, fakeNoRule) {
		t.Fatalf("request exit %d: %s", code, stderr)
	}
	keepOwnersBundle(t)
	code, stdout, stderr := runMain("logout")
	if want := "deleted the issuer session from " + store.dir + " (Supabase Auth ends it only when its tokens expire)\n"; code != 0 || stdout != "" || stderr != want {
		t.Fatalf("logout exit %d: %q %q, want %q", code, stdout, stderr, want)
	}
	if calls := issuerCalls(f); slices.Contains(calls, "POST /functions/v1/issuer/revoke") {
		t.Fatalf("logout revoked: %v", calls)
	}
	if files, want := storeFiles(t, store), []string{"default-sender", "request-key", "sender_bob"}; !slices.Equal(files, want) {
		t.Fatalf("the store holds %v, want %v", files, want)
	}
}

// notRevokedText is logout's error for one pass the issuer did not revoke, and why.
func notRevokedText(id identity, why string) string {
	return "the issuer did not revoke these passes this machine held, so each stays valid until the time named unless it was revoked before: " +
		id.token.Jti + " of " + id.name + ", valid until " + passExpiry(id.token.Exp) + ": " + why +
		"; revoke each with device-access revoke <jti> from a machine logged in to the issuer"
}

// TestLogoutRevokesAPassKeptBeforeIssuerPassesExisted: a store a CLI before issuer-passes kept holds the default user's
// pass with its renewal item and no issuer-passes; logout revokes that pass too, and says it may not know them all.
func TestLogoutRevokesAPassKeptBeforeIssuerPassesExisted(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	id := requestGranted(t, f, store, 0, "jetson-1")
	if err := store.Delete(issuerPassesAccount); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runMain("logout")
	note := store.dir + " holds no issuer-passes, so a device-access that did not list its passes kept it: logout knows the passes of anna only"
	if code != 0 || !strings.Contains(stderr, "revoked "+id.token.Jti+", a pass of anna") || !strings.Contains(stderr, note) {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	if got := revokedJtis(f); !slices.Equal(got, []string{id.token.Jti}) {
		t.Fatalf("POST /revoke for %v", got)
	}
	if files := storeFiles(t, store); !slices.Equal(files, []string{"request-key"}) {
		t.Fatalf("the store holds %v", files)
	}
}

// TestARenewalListsThePassItReplaces: in a store a CLI before issuer-passes kept, a renewal lists the pass it replaces
// as well as the new one, so logout revokes the old pass that sender:<name> no longer holds.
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
	if got := revokedJtis(f); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Fatalf("POST /revoke for %v, want %v", got, want)
	}
}

// deleteRefused is the file store whose Delete of one account fails, as a locked Keychain's does.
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

// TestALogoutWhoseDeleteFailsStillNamesWhatStaysLiveAndKeepsTheList: the issuer refuses the revoke and the store
// refuses to delete sender:anna: the error names the live pass and the failed delete, issuer-passes stays, and the next
// logout revokes the pass and deletes everything.
func TestALogoutWhoseDeleteFailsStillNamesWhatStaysLiveAndKeepsTheList(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"] = randomKey() })
	id := requestGranted(t, f, store, 0, "jetson-1")
	iss, err := openIssuer(store)
	if err != nil {
		t.Fatal(err)
	}
	f.with(func() { f.revokeStatus = http.StatusConflict })
	var stdout, stderr bytes.Buffer
	err = logout(deleteRefused{fileStore: store, account: senderAccount("anna")}, iss, &output{stdout: &stdout, stderr: &stderr})
	why := "the issuer answered 409 to POST /revoke: the owner record has no room for this revoke: 17 revoked passes would be listed, over the 16 a revoke may list"
	if want := notRevokedText(id, why) + "\nsecurity could not delete device-access/sender:anna (exit 51)"; err == nil || err.Error() != want {
		t.Fatalf("logout: %v, want %q", err, want)
	}
	if files := storeFiles(t, store); !slices.Contains(files, "issuer-passes") || !slices.Contains(files, "sender_anna") {
		t.Fatalf("the store holds %v: the list went before the pass", files)
	}
	f.with(func() { f.revokeStatus = http.StatusOK })
	if code, _, stderr := runMain("logout"); code != 0 || !strings.Contains(stderr, "revoked "+id.token.Jti) {
		t.Fatalf("logout again exit %d: %s", code, stderr)
	}
	if files := storeFiles(t, store); !slices.Equal(files, []string{"request-key"}) {
		t.Fatalf("the store holds %v after the second logout", files)
	}
}
