package cli

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const memberMe = `{"user_id":"` + testUserID + `","email":"bot@example.invalid","name":"bot","owner":false,"aal":"aal1","kinds":["info"],` +
	`"devices":[{"name":"jetson-1","node_key":"a2V5","kinds":["info","exec"],"last_seen":1764756000.5,"node_version":"v4.0.0"},` +
	`{"name":"pi-2","node_key":"a2V6","kinds":["info"],"last_seen":null,"node_version":null}]}`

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

func keptOf(t *testing.T) keptSession {
	t.Helper()
	store, err := openStore()
	if err != nil {
		t.Fatal(err)
	}
	kept, found, err := readJSON[keptSession](store, sessionAccount)
	if err != nil || !found {
		t.Fatalf("no kept session: %v", err)
	}
	return kept
}

func TestAnAgentsLoginFromTheEnvironmentIsKeptApartFromThePersonsAndReused(t *testing.T) {
	const passwordLogin = "POST /auth/v1/token?grant_type=password"
	f := newFakeHub(t)
	f.loggedIn(t) // the person's session on the same OS user
	person := keptOf(t)
	f.with(func() { f.me = memberMe })
	t.Setenv(passwordEnv, testPassword)
	for _, email := range []string{"bot@example.invalid", "Bot@Example.invalid"} {
		t.Setenv(emailEnv, email)
		code, stdout, stderr := runMain("status")
		want := "hub " + f.url + "\nbot@example.invalid: the member bot, kinds info\n" +
			"jetson-1  last order taken 2025-12-03 10:00:00 UTC ("
		if code != 0 || !strings.HasPrefix(stdout, want) ||
			!strings.HasSuffix(stdout, " ago)  node v4.0.0  kinds info,exec  node key a2V5\npi-2  no order taken yet  node -  kinds info  node key a2V6\n") {
			t.Fatalf("status exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	}
	if logins := f.count(passwordLogin); logins != 1 {
		t.Fatalf("%d password logins for two commands", logins)
	}
	if kept := keptOf(t); kept != person {
		t.Fatalf("the person's session %+v became %+v", person, kept)
	}
	store, err := openStore()
	if err != nil {
		t.Fatal(err)
	}
	if agent, found, err := readJSON[keptSession](store, sessionItem()); err != nil || !found || agent.Email != "bot@example.invalid" || agent.Hub != f.url {
		t.Fatalf("the agent's session %+v, found %t, %v", agent, found, err)
	}

	t.Setenv(emailEnv, "")
	if code, _, stderr := runMain("logout"); code != 0 || !strings.Contains(stderr, "deleted the session of "+testEmail) {
		t.Fatalf("the person's logout exit %d: %s", code, stderr)
	}
	t.Setenv(emailEnv, "bot@example.invalid")
	if code, _, stderr := runMain("status"); code != 0 || f.count(passwordLogin) != 1 {
		t.Fatalf("after the person's logout the agent's status exit %d, %d password logins: %s", code, f.count(passwordLogin), stderr)
	}

	t.Setenv(passwordEnv, "wrong")
	t.Setenv(emailEnv, "eve@example.invalid")
	code, _, stderr := runMain("status")
	if code != 1 || !strings.Contains(stderr, "the hub refused the login of eve@example.invalid with DEVICE_ACCESS_PASSWORD (the hub answered 400: Invalid login credentials)") {
		t.Fatalf("status with a wrong password exit %d: %s", code, stderr)
	}
	t.Setenv(passwordEnv, "")
	if code, _, stderr := runMain("status"); code != 1 || !strings.Contains(stderr, "DEVICE_ACCESS_EMAIL and DEVICE_ACCESS_PASSWORD go together") {
		t.Fatalf("status with an email alone exit %d: %s", code, stderr)
	}
}

// Kept, the person's session would land in the agent's store item, and the next command would replace it with a login
// of DEVICE_ACCESS_PASSWORD.
func TestLoginRefusesInAShellThatLogsInAsAnAgent(t *testing.T) {
	f := newFakeHub(t)
	t.Setenv(hubEnv, "")
	t.Setenv(emailEnv, "bot@example.invalid")
	t.Setenv(passwordEnv, testPassword)
	useStdin(t, testEmail+"\n"+testPassword+"\n")
	code, _, stderr := runMain("login", "--password", f.url+"/#"+testKey)
	if code != 1 || !strings.HasSuffix(stderr, "device-access: DEVICE_ACCESS_EMAIL is set: this shell logs in as bot@example.invalid, "+
		"an agent's login, without login; after device-access logout the next command logs in again with DEVICE_ACCESS_PASSWORD; "+
		"to log in as yourself, unset DEVICE_ACCESS_EMAIL and DEVICE_ACCESS_PASSWORD\n") {
		t.Fatalf("login with DEVICE_ACCESS_EMAIL set exit %d: %s", code, stderr)
	}
	store, err := openStore()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []string{linkAccount, sessionAccount, sessionItem()} {
		if _, found, err := store.Read(item); found || err != nil {
			t.Errorf("the store item %s: found %t, %v", item, found, err)
		}
	}
	if calls := f.called(); len(calls) != 0 {
		t.Errorf("the hub was called: %v", calls)
	}
}

// The hub refuses an agent's session that is not near its end when Auth revoked it or the owner gave a new password.
func TestAnAgentWhoseSessionTheHubRefusedLogsOutAndInAgain(t *testing.T) {
	const passwordLogin = "POST /auth/v1/token?grant_type=password"
	f := newFakeHub(t)
	f.with(func() { f.me = memberMe })
	t.Setenv(emailEnv, "bot@example.invalid")
	t.Setenv(passwordEnv, testPassword)
	if code, _, stderr := runMain("status"); code != 0 {
		t.Fatalf("status exit %d: %s", code, stderr)
	}
	f.with(func() { f.tokens = map[string]string{} })
	code, _, stderr := runMain("status")
	if code != 1 || !strings.HasSuffix(stderr, "(the access token is not valid or has expired: log in again): "+
		"run device-access logout, and the next command logs in again with DEVICE_ACCESS_PASSWORD\n") {
		t.Fatalf("status with a refused session exit %d: %s", code, stderr)
	}
	code, _, stderr = runMain("logout")
	if code != 0 || !strings.HasSuffix(stderr, "; the next command logs in again with DEVICE_ACCESS_PASSWORD\n") {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	if code, _, stderr := runMain("status"); code != 0 || f.count(passwordLogin) != 2 {
		t.Fatalf("status after logout exit %d, %d password logins: %s", code, f.count(passwordLogin), stderr)
	}
}

func TestASessionNearItsEndIsRefreshedAndKept(t *testing.T) {
	f := newFakeHub(t)
	f.with(func() { f.life, f.me = time.Minute, memberMe })
	f.loggedIn(t)
	before := keptOf(t)
	f.with(func() { f.life = time.Hour })
	if code, _, stderr := runMain("devices"); code != 0 {
		t.Fatalf("devices exit %d: %s", code, stderr)
	}
	if kept := keptOf(t); kept.AccessToken == before.AccessToken || f.count("POST /auth/v1/token?grant_type=refresh_token") != 1 {
		t.Fatalf("the session was not refreshed: %+v", kept)
	}
	f.with(func() { f.life = time.Minute })
	f.loggedIn(t)
	f.with(func() { f.refreshes = map[string]string{} })
	if code, _, stderr := runMain("devices"); code != 1 || !strings.Contains(stderr, "the session ended and the hub refused its refresh") ||
		!strings.HasSuffix(stderr, ": run device-access login\n") {
		t.Fatalf("devices with a dead refresh token exit %d: %s", code, stderr)
	}
}

func TestLoginWithAPasswordKeepsTheLinkAndAsksTheSecondFactor(t *testing.T) {
	f := newFakeHub(t)
	t.Setenv(hubEnv, "")
	f.with(func() { f.factor, f.me = true, memberMe })
	useStdin(t, testEmail+"\n"+testPassword+"\n "+testTOTPCode+" \n")
	code, _, stderr := runMain("login", "--password", f.url+"/#"+testKey)
	if code != 0 || !strings.Contains(stderr, `type the code your authenticator app shows for "phone":`) ||
		!strings.HasSuffix(stderr, "logged in to "+f.url+" as "+testEmail+" with the second factor (aal2); device-access status shows your devices\n") {
		t.Fatalf("login exit %d: %s", code, stderr)
	}
	if kept := keptOf(t); !strings.HasSuffix(kept.AccessToken, "-aal2") {
		t.Fatalf("the kept session %+v", kept)
	}
	if code, stdout, _ := runMain("link"); code != 0 || stdout != f.url+"#"+testKey+"\n" {
		t.Fatalf("the kept link: exit %d %q", code, stdout)
	}
	useStdin(t, testEmail+"\n"+testPassword+"\n000000\n")
	if code, _, stderr := runMain("login", "--password"); code != 1 || !strings.Contains(stderr, "the second factor failed (the hub answered 422: Invalid TOTP code entered); nothing was kept") {
		t.Fatalf("login with a wrong code exit %d: %s", code, stderr)
	}
}

func TestTheBrowserLoginWaitsForACodeThatWorks(t *testing.T) {
	f := newFakeHub(t)
	before := loginPort
	loginPort = 0
	t.Cleanup(func() { loginPort, openBrowser = before, openInBrowser })
	visited := make(chan []int, 1)
	openBrowser = func(target string) error {
		authorize, err := url.Parse(target)
		if err != nil {
			return err
		}
		query := authorize.Query()
		if authorize.Path != "/auth/v1/authorize" || query.Get("provider") != "github" || query.Get("code_challenge_method") != "s256" {
			t.Errorf("the authorize URL %s", target)
		}
		go func() {
			var statuses []int
			for _, visit := range []string{"error=access_denied&error_description=%1B%5B2Jno", "code=junk", "code=auth-code-1"} {
				resp, err := http.Get(query.Get("redirect_to") + "?" + visit)
				if err != nil {
					t.Error(err)
					break
				}
				resp.Body.Close()
				statuses = append(statuses, resp.StatusCode)
			}
			visited <- statuses
		}()
		return nil
	}
	code, _, stderr := runMain("login", "--provider", "github")
	if statuses := <-visited; len(statuses) != 3 || statuses[0] != 400 || statuses[2] != 200 {
		t.Errorf("the callback answered %v", statuses)
	}
	if code != 0 || !strings.Contains(stderr, "the login came back with an error of the hub's Auth: [2Jno (access_denied)") ||
		!strings.Contains(stderr, "a code that came back to the login was refused: the hub answered 404: invalid flow state") ||
		!strings.HasSuffix(stderr, "logged in to "+f.url+" as "+testEmail+"; device-access status shows your devices\n") {
		t.Fatalf("login exit %d: %s", code, stderr)
	}
}

func TestMFAEnrollKeepsTheSessionThatUsedTheFactor(t *testing.T) {
	f := newFakeHub(t)
	f.loggedIn(t)
	useStdin(t, testTOTPCode+"\n")
	code, stdout, stderr := runMain("mfa", "enroll")
	if code != 0 || stdout != "otpauth://totp/device-access:alice?secret=JBSWY3DPEHPK3PXP\nJBSWY3DPEHPK3PXP\n" || !strings.Contains(stderr, "is verified") {
		t.Fatalf("mfa enroll exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	if kept := keptOf(t); !strings.HasSuffix(kept.AccessToken, "-aal2") {
		t.Fatalf("the kept session %+v", kept)
	}
	if body := f.body("POST /auth/v1/factors"); !strings.Contains(body, `"issuer":"device-access"`) {
		t.Errorf("the factor's body %s", body)
	}
}

// Enrolled, the factor would be on the agent's login, and the hub would refuse every session DEVICE_ACCESS_PASSWORD gives.
func TestMFARefusesInAShellThatLogsInAsAnAgent(t *testing.T) {
	f := newFakeHub(t)
	t.Setenv(emailEnv, "bot@example.invalid")
	t.Setenv(passwordEnv, testPassword)
	useStdin(t, testTOTPCode+"\n")
	code, stdout, stderr := runMain("mfa", "enroll")
	if code != 1 || stdout != "" || !strings.HasSuffix(stderr, "device-access: DEVICE_ACCESS_EMAIL is set: this shell logs in as bot@example.invalid, "+
		"an agent's login, whose password cannot pass a second factor; to enroll one on your own login, unset DEVICE_ACCESS_EMAIL and DEVICE_ACCESS_PASSWORD\n") {
		t.Fatalf("mfa enroll with DEVICE_ACCESS_EMAIL set exit %d, stdout %q: %s", code, stdout, stderr)
	}
	store, err := openStore()
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.Read(sessionItem()); found || err != nil {
		t.Errorf("the agent's store item: found %t, %v", found, err)
	}
	if calls := f.called(); len(calls) != 0 {
		t.Errorf("the hub was called: %v", calls)
	}
}

func TestLogoutEndsTheSessionAndKeepsTheLink(t *testing.T) {
	f := newFakeHub(t)
	f.loggedIn(t)
	code, _, stderr := runMain("logout")
	if code != 0 || !strings.Contains(stderr, "deleted the session of "+testEmail) || f.count("POST /auth/v1/logout?scope=local") != 1 {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	if code, _, stderr := runMain("status"); code != 1 || !strings.Contains(stderr, "not logged in to "+f.url+": run device-access login") {
		t.Fatalf("status after logout exit %d: %s", code, stderr)
	}
	if code, _, stderr := runMain("logout"); code != 0 || !strings.Contains(stderr, "no session in ") {
		t.Fatalf("a second logout exit %d: %s", code, stderr)
	}
}
