package cli

import (
	"crypto/ed25519"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

func everyDevice() *ruleAnswer {
	return &ruleAnswer{Sub: "anna", Devices: []string{"*"}, Kinds: []string{"info", "exec"}, MaxDays: 7, MayAddDevices: true}
}

func withoutIssuerVariables(t *testing.T) {
	t.Setenv(issuerEnv, "")
	t.Setenv(issuerKeyEnv, "")
}

func signInLinkFilePath() string {
	return filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "device-access", "sign-in-link")
}

func postPasses(f *fakeIssuer) int {
	return len(slices.DeleteFunc(issuerCalls(f), func(call string) bool { return call != "POST /functions/v1/issuer/pass" }))
}

func TestLoginWithASignInLinkKeepsItAndLaterCommandsNeedNoVariable(t *testing.T) {
	f, store := newIssuerTest(t)
	withoutIssuerVariables(t)
	link := f.url + "#" + testAPIKey
	f.with(func() { f.code, f.rule = "auth-code-1", everyDevice() })
	done := useTestBrowser(t, f, "google", browserVisit{"code=auth-code-1", http.StatusOK})
	code, _, stderr := runMain("login", link)
	<-done
	if code != 0 || !strings.HasSuffix(stderr, "\nlogged in as "+testEmail+"\n") {
		t.Fatalf("login <sign-in link> exit %d: %s", code, stderr)
	}
	if raw, err := os.ReadFile(signInLinkFilePath()); err != nil || string(raw) != link+"\n" {
		t.Fatalf("the kept link %q %v", raw, err)
	}
	code, stdout, stderr := runMain("status")
	want := "issuer " + f.url + " (from the sign-in link in " + signInLinkFilePath() + ")\n" +
		"member anna (" + testEmail + "): devices all; kinds info,exec; passes of up to 7 days; may add devices; the owner (ISSUER_ADMINS)\n" +
		"no pass yet: the first info or exec gets one by your rule\n"
	if code != 0 || stdout != want {
		t.Fatalf("status exit %d: %q %s, want %q", code, stdout, stderr, want)
	}
	if code, stdout, _ := runMain("link"); code != 0 || stdout != link+"\n" {
		t.Fatalf("link exit %d: %q", code, stdout)
	}
	code, _, stderr = runMain("logout")
	if code != 0 || !strings.HasSuffix(stderr, "\nthe sign-in link in "+signInLinkFilePath()+" stays: device-access login logs in again\n") {
		t.Fatalf("logout exit %d: %s", code, stderr)
	}
	if _, found, _ := store.Read(issuerSessionAccount); found {
		t.Fatal("logout left the session")
	}
	if code, stdout, _ := runMain("status"); code != 0 || !strings.Contains(stdout, "\nnot logged in: run device-access login\n") {
		t.Fatalf("status after logout exit %d: %q", code, stdout)
	}
}

func TestTheEnvironmentWinsOverAKeptSignInLink(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	other := downIssuerURL(t)
	if _, err := keepSignInLink(other, "sb_publishable_other"); err != nil {
		t.Fatal(err)
	}
	if code, stdout, _ := runMain("status"); code != 0 || !strings.HasPrefix(stdout, "issuer "+f.url+" (from DEVICE_ACCESS_ISSUER)\n") {
		t.Fatalf("status exit %d: %q", code, stdout)
	}
	if code, stdout, _ := runMain("link"); code != 0 || stdout != f.url+"#"+testAPIKey+"\n" {
		t.Fatalf("link exit %d: %q", code, stdout)
	}
	code, _, stderr := runMain("login", other+"#sb_publishable_other")
	if code != 1 || !strings.Contains(stderr, "DEVICE_ACCESS_ISSUER is "+f.url+", which wins over the sign-in link's "+other) {
		t.Fatalf("login <another sign-in link> exit %d: %s", code, stderr)
	}
	withoutIssuerVariables(t)
	if code, stdout, _ := runMain("link"); code != 0 || stdout != other+"#sb_publishable_other\n" {
		t.Fatalf("link from the kept link exit %d: %q", code, stdout)
	}
	if err := os.WriteFile(signInLinkFilePath(), []byte("https://ref.supabase.test/path#key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runMain("status"); code != 1 || !strings.Contains(stderr, signInLinkFilePath()+": the sign-in link's URL") {
		t.Fatalf("a damaged link exit %d: %s", code, stderr)
	}
	if err := os.Remove(signInLinkFilePath()); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runMain("link"); code != 1 || !strings.Contains(stderr, "link works only in the issuer mode: run device-access login <sign-in link>") {
		t.Fatalf("link without an issuer exit %d: %s", code, stderr)
	}
}

func TestExecWithNoPassGetsOneByTheRuleAndSendsTheOrderWithIt(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	f.with(func() { f.rule, f.devices["pi-2"] = everyDevice(), randomKey() })
	code, stdout, stderr := runMain("exec", "jetson-1", "--", "uname -a")
	id, err := loadIdentity(store, "")
	if err != nil {
		t.Fatalf("exec exit %d: %s; %v", code, stderr, err)
	}
	if code != 0 || stdout != "ran with pass "+id.token.Jti+"\n" ||
		stderr != "device-access: got a pass of anna by your rule: devices jetson-1,pi-2, kinds info,exec, valid until "+passExpiry(id.token.Exp)+"\n" {
		t.Fatalf("exec exit %d: %q %s", code, stdout, stderr)
	}
	passes := passRequests(f)
	if len(passes) != 1 || !slices.Equal(passes[0].Devices, []string{"*"}) || !slices.Equal(passes[0].Kinds, []string{"info", "exec"}) ||
		passes[0].Days != 1 || passes[0].Agent != nil || passes[0].Sub != nil {
		t.Fatalf("the bodies of POST /pass: %+v", passes)
	}
	seed, _, _ := store.Read(requestKeyAccount(""))
	if !strings.HasPrefix(itemFile(t, store, senderAccount("anna")), seed+":") {
		t.Fatal("the pass is not kept for this machine's request key")
	}
	if item, found := readRenewalItem(t, store, "anna"); !found || item.Jti != id.token.Jti || !slices.Equal(item.Devices, []string{"*"}) {
		t.Fatalf("the renewal item %+v", item)
	}
	if got := device.received(t); len(got) != 1 || got[0] != id.pass {
		t.Fatalf("the device got %d orders", len(got))
	}
	if code, stdout, stderr := runMain("info", "jetson-1"); code != 0 || stdout != "ran with pass "+id.token.Jti+"\n" || stderr != "" {
		t.Fatalf("info exit %d: %q %q", code, stdout, stderr)
	}
	if postPasses(f) != 1 {
		t.Fatalf("the second command asked the issuer: %v", issuerCalls(f))
	}
	code, stdout, _ = runMain("status")
	if code != 0 || !strings.Contains(stdout, "\nuser anna (from "+store.dir+" item sender:anna); pass "+id.token.Jti) ||
		!strings.Contains(stdout, "\nrenews from ") {
		t.Fatalf("status exit %d: %q", code, stdout)
	}
}

func TestAPassThatDoesNotNameTheDeviceIsReplaced(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDevice(t, f, "jetson-1")
	old := requestGranted(t, f, store, time.Hour, "jetson-1", "--kinds", "info,exec")
	f.with(func() { f.grantAtOnce, f.rule = false, everyDevice() })
	pi := newFakeDevice(t, f, "pi-7")
	code, stdout, stderr := runMain("exec", "pi-7", "--", "true")
	id, err := loadIdentity(store, "")
	if err != nil || code != 0 || stdout != "ran with pass "+id.token.Jti+"\n" || id.token.Jti == old.token.Jti || id.name != "anna" || !id.key.Equal(old.key) {
		t.Fatalf("exec exit %d: %q %s; %+v %v", code, stdout, stderr, id.token, err)
	}
	if !names(id, "jetson-1") || !names(id, "pi-7") || stderr != renewedLine("anna")+passExpiry(id.token.Exp)+"\n" {
		t.Fatalf("the new pass names %+v", id.token.Hosts)
	}
	if got := pi.received(t); len(got) != 1 || got[0] != id.pass {
		t.Fatalf("pi-7 got %d orders", len(got))
	}
	if item, _ := readRenewalItem(t, store, "anna"); item.Jti != id.token.Jti {
		t.Fatalf("the renewal item names %s", item.Jti)
	}
}

func TestARuleThatDoesNotCoverTheDeviceStopsAndAsksNothing(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() {
		f.devices["jetson-1"], f.devices["pi-2"] = randomKey(), randomKey()
		f.rule = &ruleAnswer{Sub: "anna", Devices: []string{"jetson-1"}, Kinds: []string{"info"}, MaxDays: 3}
		f.admin = false
	})
	for _, c := range []struct {
		rule *ruleAnswer
		args []string
		want string
	}{
		{f.rule, []string{"exec", "pi-2", "--", "true"}, "device-access: no pass of yours names pi-2, and your rule covers only jetson-1: a pass comes only from your rule, so ask the owner to widen it: device-access member add " + testEmail + " --devices jetson-1,pi-2 --kinds info --days 3 --no-add"},
		{nil, []string{"exec", "pi-2", "--", "true"}, "has no rule in this group: ask the owner to run device-access member add " + testEmail},
		{everyDevice(), []string{"info", "nas"}, "device-access: the issuer has no device nas (it holds jetson-1,pi-2): check the name with device-access devices"},
	} {
		f.with(func() { f.rule = c.rule })
		if code, _, stderr := runMain(c.args...); code == 0 || !strings.Contains(stderr, c.want) {
			t.Fatalf("%v exit %d: %s", c.args, code, stderr)
		}
	}
	if err := store.Delete(issuerSessionAccount); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runMain("exec", "pi-2", "--", "true"); code != execFailed || !strings.Contains(stderr, "not logged in to the issuer: run device-access login") {
		t.Fatalf("not logged in: exit %d %s", code, stderr)
	}
	if n := postPasses(f); n != 0 {
		t.Fatalf("%d POST /pass were sent", n)
	}
}

func TestABundleIsNeverReplaced(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.devices["jetson-1"], f.devices["pi-2"] = randomKey(), randomKey() })
	code, bundle, stderr := runMain("pass", "bob", "--devices", "jetson-1", "--kinds", "info")
	if code != 0 {
		t.Fatalf("pass exit %d: %s", code, stderr)
	}
	f.with(func() { f.rule = everyDevice() })
	calls := len(issuerCalls(f))
	t.Setenv(bundleEnv, strings.TrimSpace(bundle))
	if code, _, stderr := runMain("info", "pi-2"); code != 1 || !strings.Contains(stderr, "the pass of bob does not name pi-2") {
		t.Fatalf("info with %s exit %d: %s", bundleEnv, code, stderr)
	}
	t.Setenv(bundleEnv, "")
	if code, _, stderr := runMain("use", strings.TrimSpace(bundle)); code != 0 {
		t.Fatalf("use exit %d: %s", code, stderr)
	}
	if code, _, stderr := runMain("info", "pi-2"); code != 1 || !strings.Contains(stderr, "the pass of bob does not name pi-2") {
		t.Fatalf("info with a kept bundle exit %d: %s", code, stderr)
	}
	if got := issuerCalls(f); len(got) != calls {
		t.Fatalf("the issuer was asked: %v", got[calls:])
	}
}

func TestMemberAddListAndRemove(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	code, stdout, stderr := runMain("member", "add", "dora@example.com")
	if code != 0 || stdout != "dora  dora@example.com  devices all  kinds info,exec  up to 1 day  adds devices\n" ||
		!strings.Contains(stderr, "added dora@example.com as dora, a new user of the project, confirmed, without a password: they sign in with Google under that email") {
		t.Fatalf("member add exit %d: %q %s", code, stdout, stderr)
	}
	f.with(func() { f.revokedByAdd = []string{strings.Repeat("c", 32)} })
	code, stdout, stderr = runMain("member", "add", "dora@example.com", "--devices", "jetson-1,pi-2", "--kinds", "info", "--days", "3", "--no-add")
	if code != 0 || stdout != "dora  dora@example.com  devices jetson-1,pi-2  kinds info  up to 3 days  does not add devices\nhttps://relay.pkarr.org  204  \n" ||
		!strings.Contains(stderr, "updated the rule of dora@example.com (dora): their live passes wider than it are revoked (1: "+strings.Repeat("c", 32)+"; owner record rev_seq 5, devices take it within 5 min), and their next info or exec gets a pass by the new rule") {
		t.Fatalf("member add again exit %d: %q %s", code, stdout, stderr)
	}
	f.with(func() { f.revokedByAdd = nil })
	if code, _, stderr := runMain("member", "add", "dora@example.com", "--days", "31"); code != 1 || !strings.Contains(stderr, "--days 31 is not a whole number from 1 to 30") {
		t.Fatalf("member add --days 31 exit %d: %s", code, stderr)
	}
	f.with(func() {
		want := []contractMember{
			{Email: "dora@example.com", Devices: []string{"*"}, Kinds: []string{"info", "exec"}, MaxDays: 1, MayAddDevices: true},
			{Email: "dora@example.com", Devices: []string{"jetson-1", "pi-2"}, Kinds: []string{"info"}, MaxDays: 3},
		}
		if len(f.memberRequests) != 2 || !sameMember(f.memberRequests[0], want[0]) || !sameMember(f.memberRequests[1], want[1]) {
			t.Errorf("the bodies of POST /member-add: %+v", f.memberRequests)
		}
	})
	runMain("member", "add", "eve@example.com")
	if code, stdout, _ := runMain("member", "list"); code != 0 ||
		stdout != "dora  dora@example.com  devices jetson-1,pi-2  kinds info  up to 3 days  does not add devices\neve  eve@example.com  devices all  kinds info,exec  up to 1 day  adds devices\n" {
		t.Fatalf("member list exit %d: %q", code, stdout)
	}
	f.with(func() { f.liveOfMember = []string{strings.Repeat("a", 32), strings.Repeat("b", 32)} })
	code, stdout, stderr = runMain("member", "remove", "dora@example.com")
	if code != 0 || stdout != "https://relay.pkarr.org  204  \n" ||
		!strings.Contains(stderr, "removed dora@example.com: their rule is deleted; their live passes are revoked (2: "+strings.Repeat("a", 32)+","+strings.Repeat("b", 32)+"); the issuer published owner record rev_seq 4") {
		t.Fatalf("member remove exit %d: %q %s", code, stdout, stderr)
	}
	f.with(func() { f.liveOfMember = nil })
	if code, _, stderr := runMain("member", "remove", "eve@example.com"); code != 0 || !strings.Contains(stderr, "removed eve@example.com: their rule is deleted; they held no live pass") {
		t.Fatalf("member remove without passes exit %d: %s", code, stderr)
	}
	if code, _, stderr := runMain("member", "remove", "eve@example.com"); code != 1 || !strings.Contains(stderr, "eve@example.com has no rule, added no device and holds no live pass: nothing changed") {
		t.Fatalf("member remove of no member exit %d: %s", code, stderr)
	}
	f.with(func() { f.admin = false })
	if code, _, stderr := runMain("member", "list"); code != 1 || !strings.Contains(stderr, "the issuer answered 403 to GET /members: /members is for the owner (ISSUER_ADMINS) only") {
		t.Fatalf("member list by a member exit %d: %s", code, stderr)
	}
	checkDispatch(t, []dispatchCase{
		{[]string{"member"}, 2, usageStart},
		{[]string{"member", "add"}, 2, usageStart},
		{[]string{"member", "list", "x"}, 2, usageStart},
		{[]string{"member", "remove"}, 2, usageStart},
	})
	withoutIssuerVariables(t)
	if code, _, stderr := runMain("member", "list"); code != 1 || !strings.Contains(stderr, "member works only in the issuer mode") {
		t.Fatalf("member list in the local mode exit %d: %s", code, stderr)
	}
}

func TestMemberRemoveSaysWhatWentAndWhatStays(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	runMain("member", "add", "dora@example.com")
	ci := strings.Repeat("d", 32)
	f.with(func() {
		f.removeFields = map[string]any{"devices_removed": []string{"doras-box"},
			"owner_passes": []map[string]any{{"jti": ci, "sub": "dora_ci", "exp": 1795187811}}}
	})
	code, _, stderr := runMain("member", "remove", "dora@example.com")
	if code != 0 || !strings.Contains(stderr, "removed dora@example.com: their rule is deleted; the devices they added are off the list: doras-box (they keep running until sudo device-access uninstall runs on them); they held no live pass\n") ||
		!strings.Contains(stderr, "a pass you signed with device-access pass for dora_ci stays valid until "+passExpiry(1795187811)+": revoke it with device-access revoke "+ci) {
		t.Fatalf("member remove exit %d: %s", code, stderr)
	}
	live := strings.Repeat("e", 32)
	f.with(func() {
		f.removeStatus = http.StatusConflict
		f.removeFields = map[string]any{"error": "the rule is deleted; the member's live passes are not revoked yet: they do not fit the owner record now",
			"not_revoked": []map[string]any{{"jti": live, "exp": 1795187811}}}
	})
	runMain("member", "add", "dora@example.com")
	code, _, stderr = runMain("member", "remove", "dora@example.com")
	if code != 1 || !strings.Contains(stderr, "removing dora@example.com: their rule is deleted\n") ||
		!strings.Contains(stderr, "the issuer: the rule is deleted; the member's live passes are not revoked yet: they do not fit the owner record now; still valid: "+live+" until "+passExpiry(1795187811)) {
		t.Fatalf("member remove refused after the rule went: exit %d %s", code, stderr)
	}
}

func sameMember(a, b contractMember) bool {
	return a.Email == b.Email && slices.Equal(a.Devices, b.Devices) && slices.Equal(a.Kinds, b.Kinds) && a.MaxDays == b.MaxDays && a.MayAddDevices == b.MayAddDevices
}

func TestAMemberWhoMayAddDevicesAddsOne(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.admin, f.rule, f.joinOnSign = false, everyDevice(), true })
	fakeGitHubRelease(t)
	code, stdout, stderr := runMain("add", "pi-7", "--wait", "1m")
	ownerKey := wire.B64(f.owner.Public().(ed25519.PublicKey))
	if code != 0 || !strings.Contains(stdout, `| sudo "$f" join -`) ||
		!strings.Contains(stderr, "this device will trust the owner key of the issuer "+f.url+" (from DEVICE_ACCESS_ISSUER): a pass works on it only when that issuer signed it\n") ||
		!strings.Contains(stderr, "its join must print the owner key "+ownerKey+"\n") ||
		!strings.Contains(stderr, "pi-7 is ready") || !strings.Contains(stderr, "; next: device-access exec pi-7 -- uname -a\n") {
		t.Fatalf("add as a member exit %d: %s %s", code, stdout, stderr)
	}
	f.with(func() {
		if f.devices["pi-7"] == "" || f.devices["pi-7"] != f.joined["pi-7"] {
			t.Errorf("registered %q, joined %q", f.devices["pi-7"], f.joined["pi-7"])
		}
		f.rule.MayAddDevices = false
	})
	if code, _, stderr := runMain("add", "pi-8", "--wait", "1m"); code != 1 || !strings.Contains(stderr, "the issuer answered 403 to POST /sign-invite: /sign-invite is for the owner and for the members who may add devices") {
		t.Fatalf("add without the flag exit %d: %s", code, stderr)
	}
}

func TestRemoveTakesADeviceOffTheList(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.joinOnSign = true })
	fakeGitHubRelease(t)
	if code, _, stderr := runMain("add", "pi-7", "--wait", "1m"); code != 0 {
		t.Fatalf("add exit %d: %s", code, stderr)
	}
	known := openKnownDevicesForTest(t)
	if err := known.pin("jetson-1", randomKey()); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runMain("remove", "pi-7")
	if code != 0 || stderr != "removed pi-7 from the issuer's list and "+known.path+": no new pass names it; a pass granted before works on it until it expires\n"+
		"it keeps running until sudo device-access uninstall runs on it\n" {
		t.Fatalf("remove exit %d: %s", code, stderr)
	}
	f.with(func() {
		if _, held := f.devices["pi-7"]; held || !slices.Equal(f.removed, []string{"pi-7"}) {
			t.Errorf("the issuer still holds pi-7: %v", f.removed)
		}
	})
	if pins, err := known.pinned(); err != nil || len(pins) != 1 || pins["jetson-1"] == "" {
		t.Fatalf("pins %v %v", pins, err)
	}
	if code, _, stderr := runMain("remove", "pi-7"); code != 1 || !strings.Contains(stderr, "the issuer answered 404 to POST /device-remove: no device pi-7 is registered") {
		t.Fatalf("remove again exit %d: %s", code, stderr)
	}
	withoutIssuerVariables(t)
	if code, _, stderr := runMain("remove", "jetson-1"); code != 0 || !strings.Contains(stderr, "removed jetson-1 from "+known.path) {
		t.Fatalf("remove in the local mode exit %d: %s", code, stderr)
	}
	if pins, _ := known.pinned(); len(pins) != 0 {
		t.Fatalf("pins %v", pins)
	}
	if code, _, stderr := runMain("remove", "jetson-1"); code != 1 || !strings.Contains(stderr, "no device jetson-1 in "+known.path) {
		t.Fatalf("remove of no device exit %d: %s", code, stderr)
	}
}

func TestDevicesInTheIssuerModeListsWhatTheRuleCovers(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	f.with(func() {
		f.devices["pi-2"] = randomKey()
		f.admin, f.rule = false, &ruleAnswer{Sub: "anna", Devices: []string{"jetson-1"}, Kinds: []string{"info"}, MaxDays: 1}
	})
	code, stdout, stderr := runMain("devices")
	if code != 0 || !strings.HasPrefix(stdout, "jetson-1  node key "+device.key()+"  online (record published 0 s ago, node v-test)") || strings.Count(stdout, "\n") != 1 {
		t.Fatalf("devices exit %d: %q %s", code, stdout, stderr)
	}
	f.with(func() { f.admin = true })
	code, stdout, stderr = runMain("devices")
	if code != 0 || !strings.Contains(stdout, "jetson-1  node key ") || !strings.Contains(stdout, "\npi-2  node key ") {
		t.Fatalf("devices as the owner exit %d: %q %s", code, stdout, stderr)
	}
}

func TestAnOrderToADeviceWhoseRecordIsOldSaysSoBeforeItWaits(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	newFakeDeviceAt(t, f, "jetson-1", time.Now().Add(-3*time.Hour))
	requestGranted(t, f, store, 0, "jetson-1")
	code, stdout, stderr := runMain("info", "jetson-1")
	if code != 0 || !strings.HasPrefix(stdout, "ran with pass ") ||
		!strings.Contains(stderr, "device-access: jetson-1 looks offline: its record was published 3 hours ago (a running node publishes it hourly); sending the order anyway, waiting up to 30 s") {
		t.Fatalf("info exit %d: %q %s", code, stdout, stderr)
	}
}

func TestTheNewCLIAgainstAFunctionWithoutTheMemberFlow(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.withoutMemberRoutes = true })
	device := newFakeDevice(t, f, "jetson-1")
	id := requestGranted(t, f, store, time.Hour, "jetson-1", "--kinds", "info,exec")
	if code, stdout, stderr := runMain("exec", "jetson-1", "--", "true"); code != 0 || stdout != "ran with pass "+id.token.Jti+"\n" ||
		!strings.Contains(stderr, "device-access: the pass of anna was not checked with the issuer (GET /me failed: the issuer has no GET /me") {
		t.Fatalf("exec exit %d: %q %q", code, stdout, stderr)
	}
	if code, stdout, _ := runMain("status"); code != 0 || !strings.Contains(stdout, "\nmember: unknown (the issuer has no GET /me") || !strings.Contains(stdout, "\nuser anna ") {
		t.Fatalf("status exit %d: %q", code, stdout)
	}
	if err := openKnownDevicesForTest(t).pin("jetson-1", device.key()); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runMain("devices")
	if code != 0 || !strings.HasPrefix(stdout, "jetson-1  node key "+device.key()+"  online") || !strings.Contains(stderr, "these are the devices enrolled on this machine") {
		t.Fatalf("devices exit %d: %q %s", code, stdout, stderr)
	}
	if code, _, stderr := runMain("exec", "pi-2", "--", "true"); code != execFailed || !strings.Contains(stderr, "no pass of yours names pi-2, and the issuer did not say what your rule covers: the issuer has no GET /me") {
		t.Fatalf("exec pi-2 exit %d: %s", code, stderr)
	}
	if code, _, stderr := runMain("member", "list"); code != 1 || !strings.Contains(stderr, "the issuer answered 404 to GET /members") {
		t.Fatalf("member list exit %d: %s", code, stderr)
	}
	if n := postPasses(f); n != 1 {
		t.Fatalf("%d POST /pass, want only request's", n)
	}
}

const askForExec = "device-access: your pass for jetson-1 allows info only; ask the owner for a pass with exec\n"

// refusedExec runs exec, which must stop before the order goes out, its stderr ending with want; it returns stderr.
func refusedExec(t *testing.T, device *fakeDevice, want string, args ...string) string {
	t.Helper()
	code, stdout, stderr := runMain(append(append([]string{"exec", "jetson-1"}, args...), "--", "true")...)
	if code != execFailed || stdout != "" || !strings.HasSuffix(stderr, want) {
		t.Fatalf("exec %v: exit %d %q %q, want %q", args, code, stdout, stderr, want)
	}
	if got := device.received(t); len(got) != 0 {
		t.Fatalf("the device got %d orders", len(got))
	}
	return stderr
}

// ranExec runs exec, whose order must reach the device.
func ranExec(t *testing.T, args ...string) {
	t.Helper()
	if code, stdout, stderr := runMain(append(append([]string{"exec", "jetson-1"}, args...), "--", "true")...); code != 0 || !strings.HasPrefix(stdout, "ran with pass ") {
		t.Fatalf("exec %v: exit %d %q %q", args, code, stdout, stderr)
	}
}

// The hint names request only where it gets a pass with exec, and the command it names does.
func TestAPassFromTheIssuerWithoutExecNamesTheRequestThatAddsIt(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	requestGranted(t, f, store, 0, "jetson-1", "--kinds", "info")
	f.with(func() { f.grantAtOnce = false })
	hint := "device-access request jetson-1 --kinds info,exec"
	want := "device-access: your pass for jetson-1 allows info only; your rule allows exec: " + hint + "\n"
	if stderr := refusedExec(t, device, want); stderr != want {
		t.Fatalf("exec with an info pass: %q", stderr)
	}
	if code, _, stderr := runMain(strings.Fields(hint)[1:]...); code != 0 {
		t.Fatalf("the request the hint names: exit %d %s", code, stderr)
	}
	ranExec(t)
}

func TestAnAgentsPassWithoutExecNamesTheRequestOfThatAgent(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	requestGranted(t, f, store, 0, "jetson-1")
	requestGranted(t, f, store, 0, "jetson-1", "--kinds", "info", "--agent", "claude")
	f.with(func() { f.grantAtOnce = false })
	hint := "device-access request jetson-1 --kinds info,exec --agent claude"
	want := "device-access: your pass for jetson-1 allows info only; your rule allows exec: " + hint + "\n"
	if stderr := refusedExec(t, device, want, "--sender", "anna_claude"); stderr != want {
		t.Fatalf("exec with the info pass of anna_claude: %q", stderr)
	}
	if code, _, stderr := runMain(strings.Fields(hint)[1:]...); code != 0 {
		t.Fatalf("the request the hint names: exit %d %s", code, stderr)
	}
	ranExec(t, "--sender", "anna_claude")
	if id, err := loadIdentity(store, "anna_claude"); err != nil || !slices.Contains(id.token.Kinds, "exec") {
		t.Fatalf("the pass of anna_claude: %+v %v", id.token, err)
	}
}

func TestAPassByARuleWithoutExecSendsToTheOwner(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	f.with(func() { f.rule = &ruleAnswer{Sub: "anna", Devices: []string{"*"}, Kinds: []string{"info"}, MaxDays: 1} })
	stderr := refusedExec(t, device, askForExec)
	id, err := loadIdentity(store, "anna")
	if err != nil || stderr != "device-access: got a pass of anna by your rule: devices jetson-1, kinds info, valid until "+passExpiry(id.token.Exp)+"\n"+askForExec {
		t.Fatalf("exec with no pass yet: %q (%v)", stderr, err)
	}
}

func TestABundleWithoutExecSendsToTheOwnerInBothModes(t *testing.T) {
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	device := newFakeDevice(t, f, "jetson-1")
	f.with(func() { f.rule = everyDevice() })
	code, bundle, stderr := runMain("pass", "bob", "--devices", "jetson-1", "--kinds", "info")
	if code != 0 {
		t.Fatalf("pass in the issuer mode exit %d: %s", code, stderr)
	}
	t.Setenv(bundleEnv, strings.TrimSpace(bundle))
	if stderr := refusedExec(t, device, askForExec); stderr != askForExec {
		t.Fatalf("exec with an info bundle: %q", stderr)
	}

	withoutIssuerVariables(t)
	makeOwnerKey(t, store)
	if err := openKnownDevicesForTest(t).pin("jetson-1", device.key()); err != nil {
		t.Fatal(err)
	}
	t.Setenv(bundleEnv, "")
	code, bundle, stderr = runMain("pass", "bob", "--devices", "jetson-1", "--kinds", "info")
	if code != 0 {
		t.Fatalf("pass in the local mode exit %d: %s", code, stderr)
	}
	t.Setenv(bundleEnv, strings.TrimSpace(bundle))
	t.Setenv("DEVICE_ACCESS_GATEWAYS", downIssuerURL(t)) // a board read would fail otherwise
	if stderr := refusedExec(t, device, askForExec); stderr != askForExec {
		t.Fatalf("exec with an info bundle: %q", stderr)
	}
}

func TestDurationTextReadsLikeAPerson(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "0 s", 100 * time.Millisecond: "100 ms", 30 * time.Second: "30 s", 90 * time.Second: "1 min 30 s",
		10 * time.Minute: "10 min", time.Hour: "1 hour", 23*time.Hour + 41*time.Minute: "23 hours 41 min",
		day: "1 day", 26 * time.Hour: "26 hours", 7 * day: "7 days", -3 * time.Minute: "-3 min",
	} {
		if got := durationText(d); got != want {
			t.Errorf("durationText(%v) = %q, want %q", d, got, want)
		}
	}
}
