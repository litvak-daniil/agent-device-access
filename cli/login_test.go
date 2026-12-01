package cli

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
)

// useStdin makes the text the process's stdin for the rest of the test, as a pipe from a password manager would be.
func useStdin(t *testing.T, text string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stdin")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = file
	t.Cleanup(func() {
		os.Stdin = previous
		_ = file.Close()
	})
}

// TestATokenAnswerWithoutExpiresAtIsAnError: Supabase Auth sets expires_at on every token answer; one without it is
// an error that names the call, no expiry is made up from expires_in, and no session is stored.
func TestATokenAnswerWithoutExpiresAtIsAnError(t *testing.T) {
	f, store := newIssuerTest(t)
	f.with(func() { f.password, f.noExpiresAt = testPassword, true })
	useStdin(t, testPassword+"\n")
	code, _, stderr := runMain("login", "--password", "--email", testEmail)
	if code != 1 || !strings.Contains(stderr, "Supabase Auth answered the password grant without expires_at") {
		t.Fatalf("login exit %d: %s", code, stderr)
	}
	if _, found, _ := store.Read(issuerSessionAccount); found {
		t.Fatal("a session was stored from an answer without expires_at")
	}
}

// verifiedFactor gives the fake's user a verified TOTP factor and returns its id.
func (f *fakeIssuer) verifiedFactor() string {
	id := fakeUUID(1)
	f.with(func() {
		f.factors = []fakeFactor{{ID: id, Status: "verified", FriendlyName: "device-access 2026-11-28 10:00:00 UTC", FactorType: "totp"}}
	})
	return id
}

func storedSession(t *testing.T, store Store) issuerSession {
	t.Helper()
	session, err := readJSON[issuerSession](store, issuerSessionAccount)
	if err != nil {
		t.Fatal(err)
	}
	return session
}

// TestTheLoginCallbackEndsOnlyWithACodeThatWorks is §3.8.6: a callback with an error does not end the login, and its
// control bytes never reach the terminal; a code that Auth refuses keeps the login waiting; the next good code ends it.
func TestTheLoginCallbackEndsOnlyWithACodeThatWorks(t *testing.T) {
	f, store := newIssuerTest(t)
	f.with(func() { f.code = "auth-code-1" })
	hostile := url.Values{
		"error":             {"\x1b]52;c;aGVsbG8=\x07access_denied"},
		"error_description": {"Signups not allowed\u009b31m\x9b\u202e\x1b[2J for this instance"},
	}.Encode()
	done := useTestBrowser(t, f, "google",
		browserVisit{hostile, http.StatusBadRequest},
		browserVisit{"state=nothing", http.StatusBadRequest},
		browserVisit{"code=junk", http.StatusOK},
		browserVisit{"code=auth-code-1", http.StatusOK},
	)
	code, _, stderr := runMain("login")
	<-done
	if code != 0 || !strings.Contains(stderr, "logged in as "+testEmail+" (aal1)") {
		t.Fatalf("login exit %d: %s", code, stderr)
	}
	for _, want := range []string{
		"the login came back with an error of Supabase Auth: Signups not allowed31m\uFFFD[2J for this instance (]52;c;aGVsbG8=access_denied); still waiting for a login (Ctrl-C ends it)",
		"a code that came back to the login was refused: Supabase Auth answered 404 to the pkce grant: invalid flow state, no valid flow state found; still waiting for a login",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	for _, r := range stderr {
		if (unicode.IsControl(r) && r != '\n') || unicode.Is(unicode.Cf, r) {
			t.Fatalf("stderr carries the control or format character %U: %q", r, stderr)
		}
	}
	for _, escape := range []byte{0x1b, 0x07, 0x9b} { // ESC, BEL, and the byte of C1 CSI; invalid UTF-8 is shown as U+FFFD
		if strings.IndexByte(stderr, escape) >= 0 {
			t.Fatalf("stderr carries the byte %#x: %q", escape, stderr)
		}
	}
	if session := storedSession(t, store); session.AccessToken != fakeJWT("access-1", "aal1") {
		t.Fatalf("the stored session %+v", session)
	}
	f.with(func() {
		want := []string{"POST /auth/v1/token?grant_type=pkce", "POST /auth/v1/token?grant_type=pkce", "GET /auth/v1/user"}
		if !slices.Equal(f.calls, want) {
			t.Errorf("calls %v", f.calls)
		}
	})
}

// TestLoginRaisesTheSessionToAAL2WithTheCodeOfAVerifiedFactor is §3.8.4: the browser's login gives an aal1 session;
// the account has a verified TOTP factor, so the CLI asks the code, challenges and verifies, and keeps the aal2 session.
func TestLoginRaisesTheSessionToAAL2WithTheCodeOfAVerifiedFactor(t *testing.T) {
	f, store := newIssuerTest(t)
	factorID := f.verifiedFactor()
	f.with(func() { f.code = "auth-code-1" })
	useStdin(t, " "+testTOTPCode+" \n")
	done := useTestBrowser(t, f, "google", browserVisit{"code=auth-code-1", http.StatusOK})
	code, _, stderr := runMain("login")
	<-done
	if code != 0 || !strings.Contains(stderr, `type the code your authenticator app shows for "device-access 2026-11-28 10:00:00 UTC":`) ||
		!strings.Contains(stderr, "logged in as "+testEmail+" (aal2)") {
		t.Fatalf("login exit %d: %s", code, stderr)
	}
	if session := storedSession(t, store); session.AccessToken != fakeJWT("access-mfa", "aal2") || session.RefreshToken != "refresh-mfa" || session.UserID != testUserID {
		t.Fatalf("the stored session %+v", session)
	}
	f.with(func() {
		want := []string{"POST /auth/v1/token?grant_type=pkce", "GET /auth/v1/user", "POST /auth/v1/factors/" + factorID + "/challenge", "POST /auth/v1/factors/" + factorID + "/verify"}
		if !slices.Equal(f.calls, want) {
			t.Errorf("calls %v", f.calls)
		}
	})
}

// TestLoginWithPasswordReadsStdinThenAsksTheSecondFactor is §3.8.6: the email and the password from stdin, the password
// grant, then the code; the password is never shown. A wrong password and a wrong code store nothing.
func TestLoginWithPasswordReadsStdinThenAsksTheSecondFactor(t *testing.T) {
	f, store := newIssuerTest(t)
	factorID := f.verifiedFactor()
	f.with(func() { f.password = testPassword })
	useStdin(t, testEmail+"\n"+testPassword+"\n"+testTOTPCode+"\n")
	code, stdout, stderr := runMain("login", "--password")
	if code != 0 || !strings.Contains(stderr, "email:") || !strings.Contains(stderr, "password (one line of stdin):") || !strings.Contains(stderr, "logged in as "+testEmail+" (aal2)") {
		t.Fatalf("login --password exit %d: %s", code, stderr)
	}
	if strings.Contains(stdout+stderr, testPassword) {
		t.Fatal("the password was shown")
	}
	if session := storedSession(t, store); session.AccessToken != fakeJWT("access-mfa", "aal2") {
		t.Fatalf("the stored session %+v", session)
	}
	f.with(func() {
		want := []string{"POST /auth/v1/token?grant_type=password", "GET /auth/v1/user", "POST /auth/v1/factors/" + factorID + "/challenge", "POST /auth/v1/factors/" + factorID + "/verify"}
		if !slices.Equal(f.calls, want) || !slices.Equal(f.logins, []contractPassword{{Email: testEmail, Password: testPassword}}) {
			t.Errorf("calls %v, bodies %+v", f.calls, f.logins)
		}
	})

	if code, _, stderr := runMain("logout"); code != 0 {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	useStdin(t, "not the password\n")
	code, _, stderr = runMain("login", "--password", "--email", testEmail)
	if code != 1 || strings.Contains(stderr, "email:") || !strings.Contains(stderr, "Supabase Auth answered 400 to the password grant: Invalid login credentials") {
		t.Fatalf("a wrong password: exit %d %s", code, stderr)
	}
	useStdin(t, testPassword+"\n000000\n")
	code, _, stderr = runMain("login", "--password", "--email", testEmail)
	if code != 1 || !strings.Contains(stderr, "the second factor failed (Supabase Auth answered 422 to POST /factors/"+factorID+"/verify: Invalid TOTP code entered); nothing was stored: run device-access login again") {
		t.Fatalf("a wrong code: exit %d %s", code, stderr)
	}
	if _, found, _ := store.Read(issuerSessionAccount); found {
		t.Fatal("a session was stored after a wrong password or code")
	}
	useStdin(t, testPassword+"\n")
	if code, _, stderr := runMain("login", "--password", "--email", testEmail); code != 1 || !strings.Contains(stderr, "stdin ended before the answer to") {
		t.Fatalf("no code on stdin: exit %d %s", code, stderr)
	}
	if code, _, stderr := runMain("login", "--provider", "google", "--password"); code != 1 || !strings.Contains(stderr, "not both") {
		t.Fatalf("--provider with --password: exit %d %s", code, stderr)
	}
}

// TestMFAEnrollVerifiesOneCodeAndKeepsTheAAL2Session is §3.8.4: POST /factors for TOTP, the URI and the secret on
// stdout, one code, challenge and verify; the aal2 session is stored and its refresh keeps it.
func TestMFAEnrollVerifiesOneCodeAndKeepsTheAAL2Session(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	useStdin(t, testTOTPCode+"\n")
	code, stdout, stderr := runMain("mfa", "enroll")
	if code != 0 || stdout != testTOTPURI+"\n"+testTOTPSecret+"\n" || !strings.Contains(stderr, "the session in "+store.dir+" is aal2 now") {
		t.Fatalf("mfa enroll exit %d: %q %s", code, stdout, stderr)
	}
	factorID := fakeUUID(1)
	f.with(func() {
		want := []string{"POST /auth/v1/factors", "POST /auth/v1/factors/" + factorID + "/challenge", "POST /auth/v1/factors/" + factorID + "/verify"}
		enroll := f.enrolls[0]
		if !slices.Equal(f.calls, want) || len(f.enrolls) != 1 || enroll.FactorType != "totp" || enroll.Issuer == nil || *enroll.Issuer != "device-access" ||
			!strings.HasPrefix(enroll.FriendlyName, "device-access ") || f.factors[0].Status != "verified" {
			t.Errorf("calls %v, enroll %+v, factors %+v", f.calls, f.enrolls, f.factors)
		}
	})
	session := storedSession(t, store)
	if session.AccessToken != fakeJWT("access-mfa", "aal2") || session.RefreshToken != "refresh-mfa" {
		t.Fatalf("the stored session %+v", session)
	}
	session.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	if err := writeJSON(store, issuerSessionAccount, session); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runMain("member", "list"); code != 0 {
		t.Fatalf("member list after the session expired: exit %d %s", code, stderr)
	}
	if session := storedSession(t, store); session.AccessToken != fakeJWT("access-2", "aal2") || session.RefreshToken != "refresh-2" {
		t.Fatalf("the refreshed session %+v", session)
	}
}

// TestMFAEnrollWithAWrongCodeStoresNothing: Auth's 422 is the CLI's error, the factor stays unverified, and the aal1
// session stays as it was.
func TestMFAEnrollWithAWrongCodeStoresNothing(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	before := storedSession(t, store)
	useStdin(t, "000000\n")
	code, _, stderr := runMain("mfa", "enroll")
	if code != 1 || !strings.Contains(stderr, "Supabase Auth answered 422 to POST /factors/"+fakeUUID(1)+"/verify: Invalid TOTP code entered; the factor stays unverified and nothing was stored: run device-access mfa enroll again") {
		t.Fatalf("mfa enroll exit %d: %s", code, stderr)
	}
	if after := storedSession(t, store); after != before {
		t.Fatalf("the session changed: %+v", after)
	}
	f.with(func() {
		if len(f.factors) != 1 || f.factors[0].Status != "unverified" {
			t.Errorf("factors %+v", f.factors)
		}
		f.password = testPassword
	})
	// The unverified factor is no second factor: a login asks no code and stays aal1.
	useStdin(t, testPassword+"\n")
	code, _, stderr = runMain("login", "--password", "--email", testEmail)
	if code != 0 || strings.Contains(stderr, "type the code") || !strings.Contains(stderr, "logged in as "+testEmail+" (aal1)") {
		t.Fatalf("login with an unverified factor: exit %d %s", code, stderr)
	}
	if code, _, _ := runMain("mfa"); code != 2 {
		t.Fatalf("mfa without enroll: exit %d, want the usage", code)
	}
}

// TestPrintableRemovesControlAndFormatCharacters: what the terminal must never get from outside.
func TestPrintableRemovesControlAndFormatCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"a\x1b[31mb\x07c":          "a[31mbc",
		"x\u009b1my\u202ez\u200bw": "x1myzw",
		"line\nbreak\ttab\rcr":     "linebreaktabcr",
		strings.Repeat("é", 400):   strings.Repeat("é", maxShownRunes) + "...",
	} {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestAnErrorTextKeepsItsFullLengthWithoutItsEscapes: the issuer's and Auth's error texts name the failed step and
// each gateway's answer, so errorText removes control and format characters but cuts nothing, unlike the login's
// callback text.
func TestAnErrorTextKeepsItsFullLengthWithoutItsEscapes(t *testing.T) {
	reason := "no gateway answered the read of the owner record (" + strings.Repeat("https://gateway.example timeout; ", 20) + ")"
	got := errorText([]byte(`{"error":"` + reason + `\u001b]52;c;eA==\u0007‮"}`))
	if got != reason+"]52;c;eA==" {
		t.Fatalf("errorText = %q (%d runes), want the %d-rune reason without the escapes", got, len([]rune(got)), len([]rune(reason)))
	}
}
