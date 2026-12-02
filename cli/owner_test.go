package cli

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// addLine runs add jetson-1 against a fake hub; lines are stdout's.
func addLine(t *testing.T, args ...string) (int, []string, string) {
	t.Helper()
	f := newFakeHub(t)
	f.loggedIn(t)
	code, stdout, stderr := runMain(append([]string{"add", testDevice}, args...)...)
	return code, strings.Split(strings.TrimSuffix(stdout, "\n"), "\n"), stderr
}

func TestAddPrintsTheLineWithTheInviteAndTheSha256(t *testing.T) {
	f := newFakeHub(t)
	f.loggedIn(t)
	sum := strings.Repeat("ab", 32)
	code, stdout, stderr := runMain("add", testDevice, "--kinds", "info", "--download-url", "https://dl.example.invalid/device-access", "--sha256", sum)
	head := `f=$(mktemp) && curl -fsSLo "$f" 'https://dl.example.invalid/device-access' && echo "` + sum + `  $f" | sha256sum -c - && chmod +x "$f" && printf '%s\n' '`
	blob, headFound := strings.CutPrefix(stdout, head)
	blob, tailFound := strings.CutSuffix(blob, "' | sudo \"$f\" join - && rm -f \"$f\"\n")
	if code != 0 || !headFound || !tailFound {
		t.Fatalf("add exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	invite, err := wire.OpenInvite(blob, time.Now())
	if err != nil || invite.Name != testDevice || invite.Hub != f.url || invite.HubKey != testKey || strings.Join(invite.Kinds, ",") != "info" {
		t.Fatalf("the line's invite %+v, %v", invite, err)
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(f.body("POST /functions/v1/hub/devices/add")), &body)
	if got, _ := json.Marshal(body); string(got) != fmt.Sprintf(`{"hub":%q,"hub_key":%q,"kinds":["info"],"name":"jetson-1"}`, f.url, testKey) {
		t.Errorf("the body of /devices/add %s", got)
	}
	if !strings.Contains(stderr, "on jetson-1, in a terminal, as a user who may sudo, paste this line (it needs curl and sha256sum):") ||
		!strings.Contains(stderr, "the line works once, until ") {
		t.Errorf("add said %s", stderr)
	}
}

func TestAddPrintsNoLineForAnInviteOfAnotherDeviceOrHub(t *testing.T) {
	f := newFakeHub(t)
	f.loggedIn(t)
	other := wire.Invite{V: wire.Version, Typ: "invite", Name: "other", OwnerKey: wire.B64(f.owner.Public().(ed25519.PublicKey)), Hub: f.url, HubKey: testKey,
		Token: wire.B64(make([]byte, 32)), Kinds: []string{"info"}, Exp: float64(time.Now().Add(time.Hour).Unix())}
	signed, _ := wire.Sign(f.owner, other)
	f.with(func() {
		f.replies["/devices/add"] = fakeReply{200, `{"invite":"` + signed + `' ; rm -rf ~ ; '","exp":1}`}
	})
	sum := strings.Repeat("ab", 32)
	code, stdout, stderr := runMain("add", testDevice, "--download-url", "https://dl.example.invalid/d", "--sha256", sum)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "the hub's invite is not one for jetson-1 on "+f.url) {
		t.Fatalf("add exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	f.with(func() { f.replies["/devices/add"] = fakeReply{200, `{"invite":"` + signed + `","exp":1}`} })
	if code, stdout, stderr := runMain("add", testDevice, "--download-url", "https://dl.example.invalid/d", "--sha256", sum); code != 1 || stdout != "" ||
		!strings.Contains(stderr, "(it names other on "+f.url+"): no line is printed") {
		t.Fatalf("add exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
}

func TestAddChecksItsFlagsBeforeItCallsTheHub(t *testing.T) {
	f := newFakeHub(t)
	f.loggedIn(t)
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"--os", "bsd"}, `--os "bsd" is not one of linux, macos, windows`},
		{[]string{"--os", "macos", "--arch", "armv7"}, `--arch "armv7" is not one of the release's for macos: arm64, amd64`},
		{[]string{"--sha256", strings.Repeat("ab", 32)}, "--sha256 is the sha256 of one file: give it with --arch or --download-url"},
		{[]string{"--arch", "amd64", "--download-url", "https://dl.example.invalid/d"}, "give --arch or --download-url, not both"},
		{[]string{"--download-url", "https://dl.example.invalid/d'x"}, "is not http(s)://"},
		{[]string{"--arch", "amd64", "--sha256", "AB"}, "is not 64 lowercase hex characters"},
		{[]string{"--kinds", "info,shell"}, `the unknown kind "shell"`},
	} {
		code, stdout, stderr := runMain(append([]string{"add", "jetson-2"}, c.args...)...)
		if code != 1 || stdout != "" || !strings.Contains(stderr, c.says) {
			t.Errorf("add %v: exit %d %q %s", c.args, code, stdout, stderr)
		}
	}
	if code, _, stderr := runMain("add", "bad/name"); code != 1 || !strings.Contains(stderr, `"bad/name" is not a name`) {
		t.Errorf("add bad/name: exit %d %s", code, stderr)
	}
	if n := f.count("POST /functions/v1/hub/devices/add"); n != 0 {
		t.Fatalf("%d calls of /devices/add", n)
	}
}

func TestMemberAddPrintsTheAgentsTwoLines(t *testing.T) {
	f := newFakeHub(t)
	f.loggedIn(t)
	code, stdout, stderr := runMain("member", "add", "bot.one+ci@example.invalid", "--devices", "jetson-1,pi-2", "--kinds", "info")
	if code != 0 || stdout != "DEVICE_ACCESS_EMAIL=bot.one+ci@example.invalid\nDEVICE_ACCESS_PASSWORD=generated-password-1\n" {
		t.Fatalf("member add exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	if body := f.body("POST /functions/v1/hub/members/add"); body != `{"devices":["jetson-1","pi-2"],"email":"bot.one+ci@example.invalid","kinds":["info"],"name":"bot-one-ci"}` {
		t.Errorf("the body of /members/add %s", body)
	}
	useStdin(t, "a password of the owner's\n")
	code, stdout, stderr = runMain("member", "add", "carol@example.invalid", "--devices", "*", "--name", "carol", "--password-stdin")
	if code != 0 || stdout != "" || !strings.Contains(stderr, "carol@example.invalid is the member carol: devices *, kinds info,exec") {
		t.Fatalf("member add --password-stdin exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	if body := f.body("POST /functions/v1/hub/members/add"); !strings.Contains(body, `"password":"a password of the owner's"`) {
		t.Errorf("the body of /members/add %s", body)
	}
	if code, _, _ := runMain("member", "add", "dave@example.invalid"); code != 2 {
		t.Errorf("member add without --devices: exit %d", code)
	}
}

func TestTheOwnersListsAndRemovals(t *testing.T) {
	f := newFakeHub(t)
	f.loggedIn(t)
	f.with(func() {
		f.me = `{"email":"` + testEmail + `","name":"owner","owner":true,"aal":"aal2","kinds":["echo","sleep","info","exec"],"devices":[]}`
	})
	for _, c := range []struct {
		args           []string
		stdout, stderr string
		call           string
	}{
		{[]string{"status"}, "hub " + f.url + "\n" + testEmail + ": the owner (aal2)\n", "no device here yet", "GET /functions/v1/hub/me"},
		{[]string{"member", "list"}, "bot  bot@example.invalid  devices *  kinds info  added 2025-12-03\n", "", "GET /functions/v1/hub/members"},
		{[]string{"member", "remove", "bot@example.invalid"}, "", "removed bot@example.invalid", "POST /functions/v1/hub/members/remove"},
		{[]string{"remove", testDevice}, "", "removed jetson-1: its login and its orders are deleted", "POST /functions/v1/hub/devices/remove"},
		{[]string{"link"}, f.url + "#" + testKey + "\n", "give it to the members", ""},
	} {
		code, stdout, stderr := runMain(c.args...)
		if code != 0 || stdout != c.stdout || !strings.Contains(stderr, c.stderr) || (c.call != "" && f.count(c.call+"?") != 1) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", c.args, code, stdout, stderr)
		}
	}
	if body := f.body("POST /functions/v1/hub/devices/remove"); body != `{"name":"jetson-1"}` {
		t.Errorf("the body of /devices/remove %s", body)
	}
}
