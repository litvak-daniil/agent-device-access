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

	"github.com/litvak-daniil/agent-device-access/cli"
	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type cliStand struct {
	t         *testing.T
	s         *stand
	home      string
	ownerSeed string
	node      *nodeProcess
	added     ran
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
)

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

// join plays the device's half of `join`, which runs only on Linux with systemd.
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

func (c *cliStand) add(device string, joinAs func(printed []string)) ran {
	return c.addWith([]string{device, "--download-url", "https://downloads.example/device-access-linux-arm64", "--sha256", sha, "--wait", "20s"}, 1, joinAs)
}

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
	// The owner key is in the store before add, so that the node trusts it from its start.
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	c.ownerSeed = wire.B64(owner.Seed())
	secrets := filepath.Join(c.home, "device-access", "secrets")
	if err := os.MkdirAll(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "owner-key"), []byte(c.ownerSeed+"\n"), 0o600); err != nil {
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
	added := c.add(nodeName, func(printed []string) { join(t, inviteOf(t, printed[0]), c.node.nodeKey, c.s.gatewayURLs(), "") })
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
	if string(known) != nodeName+" "+c.node.nodeKey+"\n" {
		t.Fatalf("known_devices %q", known)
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
		!strings.Contains(got.stderr, "a secret like an API key") || !strings.Contains(got.stderr, "revoke it with: device-access revoke "+token.Jti+"\n") {
		t.Fatalf("pass: %+v", got)
	}
	fresh := &cliStand{t: t, s: c.s, home: t.TempDir()}
	byArch := []string{"add", "box-new", "--arch", "arm64", "--sha256", sha, "--wait", "1s"}
	made := fresh.run(nil, byArch...)
	seed := fresh.secret("owner-key")
	if made.code != 1 || !strings.Contains(made.stderr, "owner key created in ") || seed == "" {
		t.Fatalf("the first add on a machine without an owner key: %+v", made)
	}
	if again := fresh.run(nil, byArch...); again.code != 1 || strings.Contains(again.stderr, "owner key created") || fresh.secret("owner-key") != seed {
		t.Fatalf("a second add made another owner key: %+v", again)
	}
	for _, args := range [][]string{
		{"add", "x", "--download-url", "https://x/a b", "--sha256", sha},
		{"add", "x", "--download-url", "https://x/a';rm", "--sha256", sha},
		{"add", "x", "--download-url", "https://x/a?y=1", "--sha256", sha},
		{"add", "x", "--download-url", "https://x/a", "--sha256", "abc"},
		{"pass", "dave", "--devices", "ghost"},
	} {
		if got := c.run(nil, args...); got.code != 1 || got.stdout != "" {
			t.Fatalf("%v: %+v", args, got)
		}
	}
	if got := c.run([]string{"DEVICE_ACCESS_RELAYS=https://r"}, "add", "x", "--download-url", "https://x/a", "--sha256", sha); got.code != 1 || got.stdout != "" ||
		!strings.Contains(got.stderr, `DEVICE_ACCESS_RELAYS: "https://r" is not a ws:// or wss:// URL`) {
		t.Fatalf("add with a relay that is not ws(s): %+v", got)
	}
	for _, args := range [][]string{{"add"}, {"add", "x", "--download-url", "https://x/a", "--sha256", sha, "--relays", "wss://r"}} {
		if got := c.run(nil, args...); got.code != 2 {
			t.Fatalf("%v: %+v", args, got)
		}
	}
	if got := c.secret("owner-key"); got != c.ownerSeed {
		t.Fatalf("add replaced the owner key in the store: %q", got)
	}
}

func TestAddPrintsTheOneLine(t *testing.T) {
	c := newCLIStand(t)
	owner, _ := wire.Seed(c.secret("owner-key"))
	ownerKey := wire.B64(owner.Public().(ed25519.PublicKey))
	if strings.Count(c.added.stdout, "\n") != 1 ||
		!strings.Contains(c.added.stderr, "on "+nodeName+", in a terminal, as a user who may sudo, paste this line (it needs curl and sha256sum):\n") ||
		!strings.Contains(c.added.stderr, "its join must print the owner key "+ownerKey+"\n") {
		t.Fatalf("add printed %q and said %q", c.added.stdout, c.added.stderr)
	}
	for _, byArch := range []struct {
		args []string
		url  string
	}{
		{[]string{"box-a", "--arch", "arm64", "--sha256", sha, "--wait", "1s"}, "https://github.com/litvak-daniil/agent-device-access/releases/download/" + cli.ReleaseTag + "/device-access-linux-arm64"},
		{[]string{"box-b", "--arch", "amd64", "--sha256", sha, "--wait", "1s"}, "https://github.com/litvak-daniil/agent-device-access/releases/download/" + cli.ReleaseTag + "/device-access-linux-amd64"},
	} {
		got := c.addWith(byArch.args, 1, func(printed []string) {
			if !strings.Contains(printed[0], " '"+byArch.url+"' ") {
				t.Errorf("%v printed %q", byArch.args, printed)
			}
		})
		if got.code != 1 || strings.Count(got.stdout, "\n") != 1 || !strings.Contains(got.stderr, "did not join in time") ||
			!strings.Contains(got.stderr, "run device-access add "+byArch.args[0]+" again") {
			t.Fatalf("%v: %+v", byArch.args, got)
		}
	}
	httpWithoutSum := c.run(nil, "add", "box-c", "--download-url", "http://downloads.example/device-access-linux-arm64", "--wait", "1s")
	if httpWithoutSum.code != 1 || httpWithoutSum.stdout != "" ||
		!strings.Contains(httpWithoutSum.stderr, "add prints no line without the download's sha256: the download URL is not https") {
		t.Fatalf("add of an http download without --sha256: %+v", httpWithoutSum)
	}
	for _, args := range [][]string{{"add", "x", "--arch", "arm"}, {"add", "x", "--arch", "amd64", "--download-url", "https://x/a"},
		{"add", "x", "--sha256", sha}, {"add", "x", "--os", "darwin"}, {"add", "x", "--os", "windows", "--arch", "armv7"}} {
		if got := c.run(nil, args...); got.code != 1 || got.stdout != "" {
			t.Fatalf("%v: %+v", args, got)
		}
	}
}

func TestOrdersAndTheirRefusals(t *testing.T) {
	c := newCLIStand(t)
	claude, reader := c.bundle("claude", "info,exec"), c.bundle("reader", "info")
	if got := c.run(with(reader), "exec", nodeName, "--", "id"); got.code != 255 || got.stderr != "device-access: your pass for "+nodeName+" allows info only; ask the owner for a pass with exec\n" {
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

func TestAddRefusesWhatItCannotTrust(t *testing.T) {
	c := newCLIStand(t)
	timedOut := c.add("late-box", func([]string) {})
	if timedOut.code != 1 || !strings.Contains(timedOut.stderr, "did not join in time") {
		t.Fatalf("add without a join: %+v", timedOut)
	}
	// The device ran the first line after add stopped waiting: add again pins it once it runs the new line.
	join(t, inviteOf(t, timedOut.stdout), c.node.nodeKey, c.s.gatewayURLs(), "")
	late := c.add("late-box", func(printed []string) { join(t, inviteOf(t, printed[0]), c.node.nodeKey, c.s.gatewayURLs(), "") })
	if late.code != 0 || !strings.Contains(late.stderr, "late-box is ready: node key "+c.node.nodeKey) {
		t.Fatalf("add again after a late join: %+v", late)
	}
	renamed := c.add("named-box", func(printed []string) { join(t, inviteOf(t, printed[0]), c.node.nodeKey, c.s.gatewayURLs(), "other") })
	if renamed.code != 1 || !strings.Contains(renamed.stderr, `names "other"`) {
		t.Fatalf("a record for another name: %+v", renamed)
	}
	known, _ := os.ReadFile(filepath.Join(c.home, "device-access", "known_devices"))
	if strings.Contains(string(known), "named-box") {
		t.Fatalf("pinned what it could not trust: %s", known)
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
