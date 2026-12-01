package node

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/pkarr"

	"github.com/litvak-daniil/agent-device-access/wire"

	"github.com/litvak-daniil/agent-device-access/records"
)

// goldenSeed is bytes start, start+1, ... start+31.
func goldenSeed(start byte) []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = start + byte(i)
	}
	return seed
}

// TestTheEnrollmentRecordMatchesTheGoldenFile: node/testdata/enrollment-record.hex is the record of invite seed
// 00..1f, node seed 20..3f, name box, timestamp 1795000000000000.
func TestTheEnrollmentRecordMatchesTheGoldenFile(t *testing.T) {
	invite := ed25519.NewKeyFromSeed(goldenSeed(0))
	node := ed25519.NewKeyFromSeed(goldenSeed(32))
	v, err := pkarr.BuildRecord(invite.Public().(ed25519.PublicKey), records.EnrollmentEntries("box", node.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pkarr.Sign(invite, 1795000000000000, v)
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile("testdata/enrollment-record.hex")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(packet.Payload()); got != strings.TrimSpace(string(golden)) {
		t.Fatalf("the enrollment record changed:\n%s", got)
	}
}

func TestJoinPublishesTheEnrollmentRecordThroughEveryGatewayAndNeedsOne(t *testing.T) {
	var mu sync.Mutex
	bodies := map[string][]byte{}
	gateway := func(status int) *httptest.Server {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			body, _ := io.ReadAll(req.Body)
			mu.Lock()
			bodies[req.Host] = body
			mu.Unlock()
			w.WriteHeader(status)
		}))
		t.Cleanup(server.Close)
		return server
	}
	taking, refusing := gateway(http.StatusNoContent), gateway(http.StatusTooManyRequests)
	inviteKey := ed25519.NewKeyFromSeed(goldenSeed(0))
	invite := wire.Invite{Name: "box", InviteSeed: wire.B64(goldenSeed(0))}
	node := ed25519.NewKeyFromSeed(goldenSeed(32)).Public().(ed25519.PublicKey)
	clk := &clock.Clock{Local: func() time.Time { return time.Unix(testNow, 0) }}
	board := &pkarr.Client{Gateways: []string{taking.URL, refusing.URL}, HTTP: http.DefaultClient}
	report, err := publishEnrollment(context.Background(), board, clk, invite, node)
	if err != nil || !strings.Contains(report, ": 204") || !strings.Contains(report, ": 429") {
		t.Fatalf("report %q err %v", report, err)
	}
	for host, body := range bodies {
		packet, err := pkarr.Open(inviteKey.Public().(ed25519.PublicKey), body)
		if err != nil || packet.Timestamp != uint64(testNow)*1_000_000 {
			t.Fatalf("%s got %v ts %d", host, err, packet.Timestamp)
		}
		fields, _ := pkarr.RecordFields(inviteKey.Public().(ed25519.PublicKey), packet.V)
		if !slices.Equal(fields["name"], []string{"box"}) || !slices.Equal(fields["device"], []string{wire.B64(node)}) {
			t.Fatalf("fields %v", fields)
		}
	}
	board.Gateways = []string{refusing.URL}
	if _, err := publishEnrollment(context.Background(), board, clk, invite, node); err == nil || !strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("with no gateway taking it: %v", err)
	}
}

// TestAJoinThatFailsKeepsTheRunningInstallsOwnerRecord (review finding 6): a device runs for owner A; a join with owner
// B's invite that no gateway takes installs nothing, so A's owner-record.txt, its revocations across a restart, must
// still be there, and the running service is left alone (replace, which moves the running binary aside on Windows, does not run). A
// join that gets through runs replace once and removes the record once node.env names owner B.
func TestAJoinThatFailsKeepsTheRunningInstallsOwnerRecord(t *testing.T) {
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }))
	defer refusing.Close()
	taking := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer taking.Close()
	r := newRig(t) // owner A, its record kept in the state directory
	dir := t.TempDir()
	paths := installPaths{stateDir: dir + "/state", binary: dir + "/bin/device-access", configDir: dir + "/etc", envFile: dir + "/etc/node.env"}
	store, err := openStore(paths.stateDir)
	if err != nil || store.saveOwnerRecord(r.ownerRecord(10, 1, testID("revoked by A"))) != nil {
		t.Fatalf("the running install's owner record: %v", err)
	}
	ownerB := newParty(t)
	invite := wire.Invite{V: wire.Version, Typ: "invite", Name: "box", OwnerKey: wire.B64(ownerB.pub), InviteSeed: wire.B64(goldenSeed(0)),
		Gateways: []string{refusing.URL}, Relays: []string{"wss://relay.example"}, Kinds: []string{"info"}, Exp: testNow + 60}
	clk := &clock.Clock{Local: func() time.Time { return time.Unix(testNow, 0) }}
	board := &pkarr.Client{Gateways: []string{refusing.URL}, HTTP: http.DefaultClient}
	stopped := 0
	stopTheService := func(staged, target string) error { stopped++; return os.Rename(staged, target) }
	if _, err := enrollAndConfigure(context.Background(), paths, invite, clk, board, stopTheService); err == nil || !strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("a join no gateway took: %v", err)
	}
	if stopped != 0 {
		t.Fatal("a join no gateway took ran replace: on Windows it would have moved the running binary aside")
	}
	if _, err := os.Stat(paths.stateDir + "/" + ownerRecordFile); err != nil {
		t.Fatalf("a failed join removed the running install's owner record: %v", err)
	}
	if _, err := os.Stat(paths.envFile); !os.IsNotExist(err) {
		t.Fatalf("a failed join wrote node.env: %v", err)
	}
	board.Gateways = []string{taking.URL}
	if _, err := enrollAndConfigure(context.Background(), paths, invite, clk, board, stopTheService); err != nil || stopped != 1 {
		t.Fatalf("join: %v; replace ran %d times", err, stopped)
	}
	env, _ := os.ReadFile(paths.envFile)
	if _, err := os.Stat(paths.stateDir + "/" + ownerRecordFile); !os.IsNotExist(err) || !strings.Contains(string(env), "OWNER_KEY="+wire.B64(ownerB.pub)+"\n") {
		t.Fatalf("after the join: owner record %v, node.env %q", err, env)
	}
}

// TestRunSetsTheEnvironmentFromTheEnvFile: `run --env-file` (launchd, the Windows service) sets each line of node.env
// over the environment, as systemd's EnvironmentFile= does; a missing file is the error.
func TestRunSetsTheEnvironmentFromTheEnvFile(t *testing.T) {
	path := t.TempDir() + "/node.env"
	text := envText(wire.Invite{Name: "box", OwnerKey: "key", Gateways: []string{"https://g1", "https://g2"}, Kinds: []string{"info", "exec"}})
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		name, _, _ := strings.Cut(line, "=")
		t.Setenv(name, "") // restored after the test
	}
	t.Setenv("NODE_NAME", "from-the-environment")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setEnvFrom(path); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"NODE_NAME": "box", "PKARR_GATEWAYS": "https://g1,https://g2", "ALLOWED_KINDS": "info,exec", "NODE_STATE_DIR": installed.stateDir, "DIRECT_ADDR": "127.0.0.1:7701"} {
		if got := os.Getenv(name); got != want {
			t.Errorf("%s=%q, want %q", name, got, want)
		}
	}
	if err := setEnvFrom(path + ".missing"); err == nil {
		t.Fatal("a missing env file is no error")
	}
}

// TestInstallPathsKeepTheStateUnlessPurged: on every OS uninstall without --purge keeps the node key, so a join again
// is the same device; --purge removes it.
func TestInstallPathsKeepTheStateUnlessPurged(t *testing.T) {
	for _, path := range installed.removed {
		if path == installed.stateDir || strings.HasPrefix(installed.stateDir, path+string(os.PathSeparator)) || path == installed.stateDir+string(os.PathSeparator)+nodeKeyFile {
			t.Errorf("uninstall removes %s, which holds the state %s", path, installed.stateDir)
		}
	}
	if !slices.Contains(installed.purged, installed.stateDir) {
		t.Errorf("--purge leaves the state %s (it removes %v)", installed.stateDir, installed.purged)
	}
	if !slices.Contains(installed.removed, installed.envFile) && !slices.Contains(installed.removed, installed.configDir) {
		t.Errorf("uninstall leaves node.env %s (it removes %v)", installed.envFile, installed.removed)
	}
}

// testInvite is an invite with only what node.env needs from it.
func testInvite() wire.Invite {
	return wire.Invite{Name: "box", OwnerKey: "key", Kinds: []string{"info"}}
}

// TestJoinReadsTheInviteAsAShellPipesIt: join - takes the invite whatever the shell put around it: the line end of
// printf or echo, CRLF, and the byte order mark Windows PowerShell 5.1 can put before what it pipes into a program;
// the argument too. What is inside stays as it is.
func TestJoinReadsTheInviteAsAShellPipesIt(t *testing.T) {
	const blob = "eyJ2IjozfQ.c2ln"
	for _, piped := range []string{blob, blob + "\n", blob + "\r\n", "\uFEFF" + blob + "\r\n", " \uFEFF" + blob + " \r\n\r\n", "\t" + blob + "\uFEFF\n"} {
		if got, err := inviteText("-", strings.NewReader(piped)); err != nil || got != blob {
			t.Errorf("stdin %q: %q %v", piped, got, err)
		}
	}
	if got, err := inviteText("\uFEFFK7QM-3XRA-9TPW\r\n", strings.NewReader("")); err != nil || got != "K7QM-3XRA-9TPW" {
		t.Errorf("the argument: %q %v", got, err)
	}
	if got, _ := inviteText("-", strings.NewReader("a\uFEFFb")); got != "a\uFEFFb" {
		t.Errorf("a mark inside the invite went: %q", got)
	}
}

// TestAJoinThatGetsNoHealthAnswerSaysWhyTheLastAttemptFailed: the error names the last connection error, not only
// that nothing answered.
func TestAJoinThatGetsNoHealthAnswerSaysWhyTheLastAttemptFailed(t *testing.T) {
	previous := joinWaitLimit
	joinWaitLimit = time.Second
	defer func() { joinWaitLimit = previous }()
	closed := httptest.NewServer(http.NotFoundHandler())
	addr := closed.Listener.Addr().String()
	closed.Close() // nobody listens there now
	_, err := waitForHealth(addr, "box")
	if err == nil || !strings.Contains(err.Error(), "the last attempt:") || !strings.Contains(err.Error(), "connect") {
		t.Fatalf("%v", err)
	}
}

// TestAnInviteWithABadSeedFailsLoud: the invite key's seed is checked where it is used.
func TestAnInviteWithABadSeedFailsLoud(t *testing.T) {
	_, err := publishEnrollment(context.Background(), &pkarr.Client{}, clock.New(), wire.Invite{InviteSeed: "x"}, make(ed25519.PublicKey, 32))
	if err == nil || !strings.Contains(err.Error(), "the invite's seed") {
		t.Fatalf("%v", err)
	}
}

// TestAFailedCopyOfTheBinaryLeavesTheInstalledOne: the copy is made beside the installed binary before anything is
// replaced, so a copy that cannot be written, or a replace that fails, leaves the binary the service runs.
func TestAFailedCopyOfTheBinaryLeavesTheInstalledOne(t *testing.T) {
	target := filepath.Join(t.TempDir(), "bin", "device-access")
	write(t, target, "the installed binary", 0o755)
	replaced := 0
	replace := func(staged, target string) error { replaced++; return os.Rename(staged, target) }
	// The copy cannot be written: its place is a directory with something in it.
	write(t, target+".new/inside", "x", 0o600)
	if err := installBinary(target, replace); err == nil || replaced != 0 {
		t.Fatalf("a copy that cannot be written: %v, replace ran %d times", err, replaced)
	}
	if got, _ := os.ReadFile(target); string(got) != "the installed binary" {
		t.Fatalf("the installed binary is %q", got)
	}
	if err := os.RemoveAll(target + ".new"); err != nil {
		t.Fatal(err)
	}
	// The replace fails: the copy is removed and the installed binary stays.
	failing := func(string, string) error { return errors.New("the swap failed") }
	if err := installBinary(target, failing); err == nil || !strings.Contains(err.Error(), "the swap failed") {
		t.Fatalf("a replace that fails: %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "the installed binary" {
		t.Fatalf("the installed binary is %q", got)
	}
	if _, err := os.Stat(target + ".new"); !os.IsNotExist(err) {
		t.Fatalf("the copy stays: %v", err)
	}
	// And it works: the installed binary is the running one now.
	if err := installBinary(target, replace); err != nil || replaced != 1 {
		t.Fatalf("a good install: %v, replace ran %d times", err, replaced)
	}
	if got, _ := os.ReadFile(target); string(got) == "the installed binary" {
		t.Fatal("the binary was not replaced")
	}
}

// TestMovingAsideGivesTheOldBinaryBackWhenTheSwapFails: Windows replaces a running binary by renaming it to .old; when
// the copy then cannot be moved in, the .old goes back and the service path has its binary.
func TestMovingAsideGivesTheOldBinaryBackWhenTheSwapFails(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "device-access.exe")
	write(t, target, "old", 0o755)
	write(t, target+".old", "an .old of an earlier join", 0o755)
	if err := replaceMovingAside(filepath.Join(dir, "missing.new"), target); err == nil {
		t.Fatal("a swap of a copy that is not there succeeded")
	}
	if got, _ := os.ReadFile(target); string(got) != "old" {
		t.Fatalf("the service path holds %q", got)
	}
	write(t, filepath.Join(dir, "new"), "new", 0o755)
	if err := replaceMovingAside(filepath.Join(dir, "new"), target); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "new" {
		t.Fatalf("the service path holds %q", got)
	}
	if got, _ := os.ReadFile(target + ".old"); string(got) != "old" {
		t.Fatalf("the .old holds %q", got)
	}
	first := filepath.Join(dir, "fresh", "device-access.exe") // a first install: nothing to move aside
	write(t, filepath.Join(dir, "staged"), "first", 0o755)
	if err := os.MkdirAll(filepath.Dir(first), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := replaceMovingAside(filepath.Join(dir, "staged"), first); err != nil {
		t.Fatalf("a first install: %v", err)
	}
}
