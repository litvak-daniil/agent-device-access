package contract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/shortcode"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// cliStand is the binary as the owner's and the users' command line: a file store in a config dir of its own, the
// fakes, and one node with the owner key `init` made.
type cliStand struct {
	t     *testing.T
	s     *stand
	home  string
	node  *nodeProcess
	added ran // what the add of the node printed
}

type ran struct {
	code           int
	stdout, stderr string
}

func (c *cliStand) run(env []string, args ...string) ran {
	return c.runWithStdin("", env, args...)
}

func (c *cliStand) runWithStdin(stdin string, env []string, args ...string) ran {
	cmd := exec.Command(binary, args...)
	cmd.Env = append(c.env(), env...)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	}
	return ran{code, stdout.String(), stderr.String()}
}

// env is the CLI's whole environment: a file store and a config dir of the test's own, and the fakes.
func (c *cliStand) env() []string {
	return []string{"HOME=" + c.home, "XDG_CONFIG_HOME=" + c.home, "DEVICE_ACCESS_STORE=file", "PATH=" + os.Getenv("PATH"),
		"DEVICE_ACCESS_GATEWAYS=" + strings.Join(c.s.gatewayURLs(), ","), "DEVICE_ACCESS_RELAYS=" + strings.Join(c.s.relayURLs(), ",")}
}

func (c *cliStand) secret(account string) string {
	raw, _ := os.ReadFile(filepath.Join(c.home, "device-access", "secrets", strings.ReplaceAll(account, ":", "_")))
	return strings.TrimSpace(string(raw))
}

var (
	inviteInLine = regexp.MustCompile(`^f=\$\(mktemp\) && curl -fsSLo "\$f" '[^']+' && echo "[0-9a-f]{64}  \$f" \| sha256sum -c - && chmod \+x "\$f" && printf '%s\\n' '([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)' \| sudo "\$f" join - && rm -f "\$f"$`)
	codeInLine   = regexp.MustCompile(`^chmod \+x d && printf %s ([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}) \| sudo \./d join --gateways (\S+)$`)
)

// inviteOf is the invite in the one line among what add printed.
func inviteOf(t *testing.T, printed string) string {
	t.Helper()
	for _, line := range strings.Split(printed, "\n") {
		if match := inviteInLine.FindStringSubmatch(strings.TrimSpace(line)); match != nil {
			return match[1]
		}
	}
	t.Fatalf("no one line in %q", printed)
	return ""
}

// codeOf is the code and the gateways of the short join line.
func codeOf(t *testing.T, line string) (shortcode.Code, []string) {
	t.Helper()
	match := codeInLine.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		t.Fatalf("no code in the line %q", line)
	}
	code, err := shortcode.Parse(match[1])
	if err != nil {
		t.Fatal(err)
	}
	return code, wire.CommaList(match[2])
}

// codeRecord is the newest record the gateways serve under the code, or nil.
func codeRecord(t *testing.T, code shortcode.Code, gateways []string) *pkarr.Packet {
	t.Helper()
	pub := code.RecordKey().Public().(ed25519.PublicKey)
	packet, _ := (&pkarr.Client{Gateways: gateways, HTTP: http.DefaultClient}).GetNewest(context.Background(), pub)
	return packet
}

// inviteUnder reads the invite under the code of the short join line, as join on the device does.
func inviteUnder(t *testing.T, line string) string {
	t.Helper()
	code, gateways := codeOf(t, line)
	packet := codeRecord(t, code, gateways)
	if packet == nil {
		t.Fatalf("no record under the code %s", code)
	}
	sealed, err := records.ParseShortInvite(code.RecordKey().Public().(ed25519.PublicKey), *packet)
	if err != nil || sealed == nil {
		t.Fatalf("the record under the code: %v %v", sealed, err)
	}
	blob, err := code.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

// join plays the device's half of `join` (which runs only on Linux with systemd): the enrollment record under the
// invite key, with this node key, through these gateways.
func join(t *testing.T, blob string, nodeKey string, gateways []string, name string) {
	t.Helper()
	var invite wire.Invite
	if err := wire.Peek(blob, &invite); err != nil {
		t.Fatal(err)
	}
	if name == "" {
		name = invite.Name
	}
	inviteKey, _ := wire.Seed(invite.InviteSeed)
	key, _ := wire.PublicKey(nodeKey)
	v, _ := pkarr.BuildRecord(inviteKey.Public().(ed25519.PublicKey), records.EnrollmentEntries(name, key))
	packet, _ := pkarr.Sign(inviteKey, uint64(time.Now().UnixMicro()), v)
	for _, result := range (&pkarr.Client{Gateways: gateways, HTTP: http.DefaultClient}).PutAll(context.Background(), inviteKey.Public().(ed25519.PublicKey), packet) {
		if !result.OK() {
			t.Fatalf("enrollment record: %v", result)
		}
	}
}

// add runs `add <device> --download-url .. --sha256 .. --wait 20s` in the background; see addWith.
func (c *cliStand) add(device string, joinAs func(printed []string)) ran {
	return c.addWith([]string{device, "--download-url", "https://downloads.example/device-access-linux-arm64", "--sha256", sha, "--wait", "20s"}, 3, joinAs)
}

// addWith runs `add` in the background, plays join when the lines (the one line when add has a sha256, then the two
// short ones) appeared, and returns what add printed.
func (c *cliStand) addWith(args []string, lines int, joinAs func(printed []string)) ran {
	cmd := exec.Command(binary, append([]string{"add"}, args...)...)
	cmd.Env = c.env()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		c.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		c.t.Fatal(err)
	}
	reader := bufio.NewReader(pipe)
	var printed []string
	for len(printed) < lines {
		line, err := reader.ReadString('\n')
		if err != nil {
			_ = cmd.Wait()
			c.t.Fatalf("add printed %d lines: %v %s", len(printed), err, stderr.String())
		}
		printed = append(printed, strings.TrimSpace(line))
	}
	joinAs(printed)
	rest, _ := io.ReadAll(reader)
	err = cmd.Wait()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	}
	return ran{code, strings.Join(printed, "\n") + "\n" + string(rest), stderr.String()}
}

func newCLIStand(t *testing.T) *cliStand {
	c := &cliStand{t: t, s: newStand(t), home: t.TempDir()}
	if got := c.run(nil, "init"); got.code != 0 {
		t.Fatalf("init: %v", got)
	}
	owner, err := wire.Seed(c.secret("owner-key"))
	if err != nil {
		t.Fatal(err)
	}
	c.node = newNode(t, c.s, owner.Public().(ed25519.PublicKey), "info,exec")
	c.node.start()
	if !c.node.up() {
		t.Fatal("the node never subscribed")
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("node log:\n" + c.node.log())
		}
	})
	added := c.add(nodeName, func(printed []string) {
		blob := inviteUnder(t, printed[2])
		if blob != inviteOf(t, printed[0]) {
			t.Fatal("the code's record holds another invite than the one line")
		}
		join(t, blob, c.node.nodeKey, c.s.gatewayURLs(), "")
	})
	if added.code != 0 || !strings.Contains(added.stderr, nodeName+" is ready: node key "+c.node.nodeKey) {
		t.Fatalf("add: %+v", added)
	}
	c.added = added
	return c
}

func (c *cliStand) bundle(user, kinds string) string {
	got := c.run(nil, "pass", user, "--devices", nodeName, "--kinds", kinds, "--days", "1")
	if got.code != 0 || strings.Count(got.stdout, "\n") != 1 {
		c.t.Fatalf("pass: %+v", got)
	}
	return strings.TrimSpace(got.stdout)
}

func with(bundle string) []string { return []string{"DEVICE_ACCESS_BUNDLE=" + bundle} }

func TestTheOwnerAddsADeviceAndTwoUsersReachIt(t *testing.T) {
	c := newCLIStand(t)
	known, _ := os.ReadFile(filepath.Join(c.home, "device-access", "known_devices"))
	if string(known) != nodeName+" "+c.node.nodeKey+"\n" || c.secret("invite:"+nodeName) != "" {
		t.Fatalf("known_devices %q; the invite is not used up", known)
	}
	alice, bob := c.bundle("alice", "info,exec"), c.bundle("bob", "info,exec")
	first := c.run(with(alice), "exec", nodeName, "--", outErrExit3)
	if first.code != 3 || first.stdout != outErrPrinted || first.stderr != "" {
		t.Fatalf("alice's exec: %+v", first)
	}
	if got := c.runWithStdin(bob+"\n", nil, "use", "-"); got.code != 0 || !strings.Contains(got.stderr, "it is the default user now") {
		t.Fatalf("use: %+v", got)
	}
	if got := c.run(nil, "exec", nodeName, "--", succeed); got.code != 0 {
		t.Fatalf("bob's exec from the store: %+v", got)
	}
	status := c.run(nil, "status")
	if status.code != 0 || !strings.Contains(status.stdout, "user bob") || !strings.Contains(status.stdout, nodeName+"  online (record published") {
		t.Fatalf("status: %+v", status)
	}
	senders := map[any]bool{}
	for _, entry := range c.node.journal() {
		senders[entry["sender"]] = true
	}
	if !senders["alice"] || !senders["bob"] {
		t.Fatalf("the journal names %v", senders)
	}
	if got := c.run(nil, "devices"); got.code != 0 || !strings.Contains(got.stdout, nodeName+"  node key "+c.node.nodeKey+"  online") {
		t.Fatalf("devices: %+v", got)
	}
}

func TestAddAndPassPrintWhatTheyPromise(t *testing.T) {
	c := newCLIStand(t)
	got := c.run(nil, "pass", "carol", "--devices", nodeName, "--kinds", "info", "--days", "2")
	var bundle struct {
		V                       int
		Typ, Sender, Seed, Pass string
	}
	raw, _ := wire.Unb64(strings.TrimSpace(got.stdout))
	_ = json.Unmarshal(raw, &bundle)
	var token wire.Token
	_ = wire.Peek(bundle.Pass, &token)
	if bundle.Typ != "bundle" || bundle.Sender != "carol" || token.Sub != "carol" || len(token.Hosts) != 1 || token.Hosts[0].Key != c.node.nodeKey ||
		!strings.Contains(got.stderr, "a secret like an API key") || !strings.Contains(got.stderr, "export DEVICE_ACCESS_BUNDLE=<bundle>") {
		t.Fatalf("pass: %+v", got)
	}
	for _, args := range [][]string{
		{"add", "x", "--download-url", "https://x/a b", "--sha256", sha},
		{"add", "x", "--download-url", "https://x/a';rm", "--sha256", sha},
		{"add", "x", "--download-url", "https://x/a?y=1", "--sha256", sha},
		{"add", "x", "--download-url", "https://x/a", "--sha256", "abc"},
		{"add", "x", "--download-url", "https://x/a", "--sha256", sha, "--relays", "https://r"},
		{"pass", "dave", "--devices", "ghost"},
	} {
		if got := c.run(nil, args...); got.code != 1 || got.stdout != "" {
			t.Fatalf("%v: %+v", args, got)
		}
	}
	if got := c.run(nil, "add"); got.code != 2 {
		t.Fatalf("add without a device: %+v", got)
	}
	if got := c.run(nil, "init"); got.code != 1 || !strings.Contains(got.stderr, "init never replaces one") {
		t.Fatalf("init again: %+v", got)
	}
	elsewhere := filepath.Join(t.TempDir(), "known_devices")
	known, _ := os.ReadFile(filepath.Join(c.home, "device-access", "known_devices"))
	_ = os.WriteFile(elsewhere, known, 0o600)
	moved := c.run([]string{"DEVICE_ACCESS_KNOWN_DEVICES=" + elsewhere, "XDG_CONFIG_HOME=" + t.TempDir()}, "devices")
	if moved.code != 0 || !strings.Contains(moved.stdout, nodeName+"  node key "+c.node.nodeKey) {
		t.Fatalf("DEVICE_ACCESS_KNOWN_DEVICES (as in 16b7710): %+v", moved)
	}
}

// The short lines: add prints the one line first, then the download and the join with the code; the code's record
// holds the invite of the one line until the device joined (newCLIStand checks that), the used-up record after; the
// default download URL is the release's; with an http download URL and no --sha256 add reads no sha256 and prints the
// short lines alone, saying why; a record someone else wrote under the code stops add.
func TestTheShortCode(t *testing.T) {
	c := newCLIStand(t)
	printed := strings.Split(strings.TrimSpace(c.added.stdout), "\n")
	code, gateways := codeOf(t, printed[2])
	if len(printed) != 3 || printed[1] != "curl -fLo d https://downloads.example/device-access-linux-arm64" || strings.Join(gateways, ",") != strings.Join(c.s.gatewayURLs(), ",") {
		t.Fatalf("add printed %q", printed)
	}
	owner, _ := wire.Seed(c.secret("owner-key"))
	ownerKey := wire.B64(owner.Public().(ed25519.PublicKey))
	if !strings.Contains(c.added.stderr, "on "+nodeName+", paste this one line (it needs curl, sha256sum and sudo)") || !strings.Contains(c.added.stderr, "must be yours: "+ownerKey) ||
		!strings.Contains(c.added.stderr, "the short code "+code.String()+" reads as used now") {
		t.Fatalf("add said %q", c.added.stderr)
	}
	packet := codeRecord(t, code, gateways)
	if packet == nil {
		t.Fatal("no record under the used code")
	}
	if sealed, err := records.ParseShortInvite(code.RecordKey().Public().(ed25519.PublicKey), *packet); err != nil || sealed != nil || c.secret("short-code:"+nodeName) != "" {
		t.Fatalf("the code is not used up: %v %v", sealed, err)
	}

	// The release's download URL for one arch, with --sha256 so that add reads nothing from the release.
	for _, byDefault := range []struct {
		args []string
		url  string
	}{
		{[]string{"box-a", "--arch", "arm64", "--sha256", sha, "--wait", "1s"}, "https://github.com/litvak-daniil/agent-device-access/releases/download/v0.8.0/device-access-linux-arm64"},
		{[]string{"box-b", "--arch", "amd64", "--sha256", sha, "--wait", "1s"}, "https://github.com/litvak-daniil/agent-device-access/releases/download/v0.8.0/device-access-linux-amd64"},
	} {
		got := c.addWith(byDefault.args, 3, func(printed []string) {
			if !strings.Contains(printed[0], " '"+byDefault.url+"' ") || printed[1] != "curl -fLo d "+byDefault.url {
				t.Errorf("%v printed %q", byDefault.args, printed)
			}
		})
		if got.code != 1 || strings.Count(got.stdout, "\n") != 3 || !strings.Contains(got.stderr, "did not join in time") {
			t.Fatalf("%v: %+v", byDefault.args, got)
		}
	}
	// add again for one device: the code of the first add reads as used, the new one holds the new invite.
	boxC := []string{"add", "box-c", "--download-url", "http://downloads.example/device-access-linux-arm64", "--wait", "1s"}
	first, _ := codeOf(t, strings.Split(c.run(nil, boxC...).stdout, "\n")[1])
	again := c.run(nil, boxC...)
	second, _ := codeOf(t, strings.Split(again.stdout, "\n")[1])
	firstRecord := codeRecord(t, first, c.s.gatewayURLs())
	if firstRecord == nil || !strings.Contains(again.stderr, "the short code "+first.String()+" reads as used now") || first == second {
		t.Fatalf("add again: %+v", again)
	}
	if strings.Count(again.stdout, "\n") != 2 || !strings.Contains(again.stderr, "no one line to paste: the download URL is not https") {
		t.Fatalf("add of an http download without --sha256: %+v", again)
	}
	if sealed, err := records.ParseShortInvite(first.RecordKey().Public().(ed25519.PublicKey), *firstRecord); err != nil || sealed != nil {
		t.Fatalf("the first code still holds an invite: %v", err)
	}
	for _, args := range [][]string{{"add", "x", "--arch", "arm"}, {"add", "x", "--arch", "amd64", "--download-url", "https://x/a"},
		{"add", "x", "--sha256", sha}, {"add", "x", "--os", "darwin"}, {"add", "x", "--os", "windows", "--arch", "armv7"}} {
		if got := c.run(nil, args...); got.code != 1 || got.stdout != "" {
			t.Fatalf("%v: %+v", args, got)
		}
	}

	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	hijacked := c.addWith([]string{"hijacked-box", "--download-url", "http://downloads.example/d", "--wait", "40s"}, 2, func(printed []string) {
		code, gateways := codeOf(t, printed[1])
		other, _ := wire.Sign(stranger, wire.Invite{V: wire.Version, Typ: "invite", Name: "hijacked-box", OwnerKey: wire.B64(stranger.Public().(ed25519.PublicKey)),
			InviteSeed: wire.B64(stranger.Seed()), Gateways: gateways, Relays: c.s.relayURLs(), Kinds: []string{"exec"}, Exp: float64(time.Now().Add(time.Hour).Unix())})
		sealed, _ := code.Seal(other)
		key := code.RecordKey()
		v, _ := pkarr.BuildRecord(key.Public().(ed25519.PublicKey), records.ShortInviteEntries(sealed))
		packet, _ := pkarr.Sign(key, uint64(time.Now().Add(time.Second).UnixMicro()), v)
		(&pkarr.Client{Gateways: gateways, HTTP: http.DefaultClient}).PutAll(context.Background(), key.Public().(ed25519.PublicKey), packet)
	})
	if hijacked.code != 1 || !strings.Contains(hijacked.stderr, "someone else who knows the code") {
		t.Fatalf("a record of someone else under the code: %+v", hijacked)
	}
}

func TestOrdersAndTheirRefusals(t *testing.T) {
	c := newCLIStand(t)
	claude, reader := c.bundle("claude", "info,exec"), c.bundle("reader", "info")
	if got := c.run(with(reader), "exec", nodeName, "--", "id"); got.code != 255 || !strings.Contains(got.stderr, "refused the order: kind not in token") {
		t.Fatalf("reader's exec: %+v", got)
	}
	info := c.run(with(reader), "info", nodeName)
	var facts map[string]any
	if info.code != 0 || json.Unmarshal([]byte(info.stdout), &facts) != nil || facts["node_version"] != "test" {
		t.Fatalf("info: %+v", info)
	}
	started := time.Now()
	cut := c.run(with(claude), "exec", nodeName, "--timeout-s", "1", "--", startedThenSleep)
	if cut.code != 255 || cut.stdout != startedPrinted || !strings.Contains(cut.stderr, "interrupted the order: timed out") || time.Since(started) > 10*time.Second {
		t.Fatalf("timeout: %+v", cut)
	}
	command, printed := sixtyKiBOf("c")
	if long := c.run(with(claude), "exec", nodeName, "--", command); long.stdout != printed {
		t.Fatalf("a long answer: %d bytes, %s", len(long.stdout), long.stderr)
	}
	for _, bad := range []struct {
		env  []string
		args []string
		says string
	}{
		{with(claude), []string{"exec", "elsewhere", "--", "true"}, "the pass of claude does not name elsewhere"},
		{with(claude), []string{"exec", nodeName, "--sender", "bob", "--", "true"}, "DEVICE_ACCESS_BUNDLE holds the pass of claude, not of bob"},
		{with("garbage"), []string{"exec", nodeName, "--", "true"}, "does not hold a bundle"},
		{nil, []string{"exec", nodeName, "--", "true"}, "no user: set DEVICE_ACCESS_BUNDLE"},
	} {
		if got := c.run(bad.env, bad.args...); got.code != 255 || !strings.Contains(got.stderr, bad.says) {
			t.Fatalf("%v: %+v", bad.args, got)
		}
	}
	for _, relay := range c.s.relays {
		relay.Stop()
	}
	down := c.run(with(claude), "exec", nodeName, "--", "true")
	for _, relay := range c.s.relays {
		relay.Start()
	}
	if down.code != 255 || !strings.Contains(down.stderr, "no relay of the device took the subscription") || strings.Contains(down.stderr, "panic") {
		t.Fatalf("relays down: %+v", down)
	}
}

func TestEnrollRefusesWhatItCannotTrust(t *testing.T) {
	c := newCLIStand(t)
	timedOut := c.add("late-box", func([]string) {})
	if timedOut.code != 1 || !strings.Contains(timedOut.stderr, "did not join in time") {
		t.Fatalf("add without a join: %+v", timedOut)
	}
	join(t, inviteOf(t, timedOut.stdout), c.node.nodeKey, c.s.gatewayURLs(), "")
	if got := c.run(nil, "enroll", "late-box"); got.code != 0 || !strings.Contains(got.stderr, "enrolled late-box") || !strings.Contains(got.stderr, "reads as used now") {
		t.Fatalf("enroll after the join: %+v", got)
	}
	renamed := c.add("named-box", func(printed []string) { join(t, inviteOf(t, printed[0]), c.node.nodeKey, c.s.gatewayURLs(), "other") })
	if renamed.code != 1 || !strings.Contains(renamed.stderr, `names "other"`) {
		t.Fatalf("a record for another name: %+v", renamed)
	}
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	// Two gateways serving records for different devices. add stops waiting before either record exists, so the one
	// read of enroll sees both: add's poll reads the gateways one by one and, between the two joins, could see only
	// the first and pin it (a flaky test on a slow runner).
	raced := c.addWith([]string{"raced-box", "--download-url", "https://downloads.example/device-access-linux-arm64", "--sha256", sha, "--wait", "1s"}, 3, func([]string) {})
	if raced.code != 1 || !strings.Contains(raced.stderr, "did not join in time") {
		t.Fatalf("add for the raced box: %+v", raced)
	}
	racedInvite := inviteOf(t, raced.stdout)
	join(t, racedInvite, c.node.nodeKey, c.s.gatewayURLs()[:1], "")
	join(t, racedInvite, wire.B64(stranger.Public().(ed25519.PublicKey)), c.s.gatewayURLs()[1:], "")
	if got := c.run(nil, "enroll", "raced-box"); got.code != 1 || !strings.Contains(got.stderr, "for different devices") {
		t.Fatalf("two different records: %+v", got)
	}
	known, _ := os.ReadFile(filepath.Join(c.home, "device-access", "known_devices"))
	if strings.Contains(string(known), "named-box") || strings.Contains(string(known), "raced-box") {
		t.Fatalf("pinned what it could not trust: %s", known)
	}
	expired := filepath.Join(c.home, "device-access", "secrets", "invite_old-box")
	_ = os.WriteFile(expired, []byte(wire.B64(make([]byte, 32))+":1\n"), 0o600)
	if got := c.run(nil, "enroll", "old-box"); got.code != 1 || !strings.Contains(got.stderr, "the invite for old-box expired") {
		t.Fatalf("an expired invite: %+v", got)
	}
}

func TestRevokeAndTheBoard(t *testing.T) {
	c := newCLIStand(t)
	claude := c.bundle("claude", "exec")
	jti := passID(t, claude)
	if got := c.run(with(claude), "exec", nodeName, "--", succeed); got.code != 0 {
		t.Fatalf("before revoke: %+v", got)
	}
	if got := c.run(nil, "revoke", jti); got.code != 0 || !strings.Contains(got.stderr, "revoked "+jti) {
		t.Fatalf("revoke: %+v", got)
	}
	if !waitFor(10*time.Second, func() bool {
		return strings.Contains(c.run(with(claude), "exec", nodeName, "--", succeed).stderr, "token revoked")
	}) {
		t.Fatal("the revoked pass still runs")
	}
	if got := c.run(nil, "revoke", newID()); got.code != 1 || !strings.Contains(got.stderr, "is not a pass this owner granted") {
		t.Fatalf("an unknown jti: %+v", got)
	}
	second := passID(t, c.bundle("second", "exec"))
	// No gateway answers the read before the write: nothing is stored, so the next try still compares the board with
	// the last state published (design §3.8.2).
	for _, g := range c.s.gateways {
		g.Set(func(g *fakes.Gateway) { g.Down = true })
	}
	down := c.run(nil, "revoke", second)
	for _, g := range c.s.gateways {
		g.Set(func(g *fakes.Gateway) { g.Down = false })
	}
	unread, _ := wire.Unb64(c.secret("revocations"))
	if down.code != 1 || !strings.Contains(down.stderr, "no gateway answered the read of the owner record") ||
		!strings.Contains(down.stderr, "nothing was stored or published") || strings.Contains(string(unread), second) {
		t.Fatalf("gateways down: %+v; kept %s", down, unread)
	}
	// The read is answered and no gateway takes the write: the state is stored, and the same revoke publishes it.
	for _, g := range c.s.gateways {
		g.Set(func(g *fakes.Gateway) { g.PutsDown = true })
	}
	refused := c.run(nil, "revoke", second)
	for _, g := range c.s.gateways {
		g.Set(func(g *fakes.Gateway) { g.PutsDown = false })
	}
	kept, _ := wire.Unb64(c.secret("revocations"))
	if refused.code != 1 || !strings.Contains(refused.stderr, "no gateway took the owner record") || !strings.Contains(string(kept), second) {
		t.Fatalf("no gateway takes the write: %+v; kept %s", refused, kept)
	}
	if got := c.run(nil, "revoke", second); got.code != 0 {
		t.Fatalf("revoke again: %+v", got)
	}
	// The node writes its record every REANNOUNCE_EVERY_S: once the CLI has read a newer one, the first is a rollback.
	time.Sleep(reannounceEveryS*time.Second + time.Second)
	if seen := c.run(nil, "devices"); seen.code != 0 || !strings.Contains(seen.stdout, "online") {
		t.Fatalf("the CLI did not read the newer device record: %+v", seen)
	}
	for _, g := range c.s.gateways {
		g.Set(func(g *fakes.Gateway) { g.ServeOldest = true })
	}
	stale := c.run(nil, "revoke", passID(t, c.bundle("third", "exec")))
	rolledBack := c.run(with(claude), "exec", nodeName, "--", "true")
	for _, g := range c.s.gateways {
		g.Set(func(g *fakes.Gateway) { g.ServeOldest = false })
	}
	if stale.code != 1 || !strings.Contains(stale.stderr, "the gateways serve another owner record") {
		t.Fatalf("a stale read-back: %+v", stale)
	}
	if rolledBack.code != 255 || !strings.Contains(rolledBack.stderr, "seen before") {
		t.Fatalf("an older device record than seen: %+v", rolledBack)
	}
}

func passID(t *testing.T, bundle string) string {
	raw, _ := wire.Unb64(bundle)
	var b struct{ Pass string }
	_ = json.Unmarshal(raw, &b)
	var token wire.Token
	if err := wire.Peek(b.Pass, &token); err != nil {
		t.Fatal(err)
	}
	return token.Jti
}
