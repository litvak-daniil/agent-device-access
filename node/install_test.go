package node

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
// 00..1f, node seed 20..3f, name box, timestamp 1795000000000000; tests/test_transport_codecs.py parses the same file.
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
// still be there, and the running service is left alone (beforeBinary, which stops it on Windows, does not run). A
// join that gets through runs beforeBinary once and removes the record once node.env names owner B.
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
	stopTheService := func() error { stopped++; return nil }
	if _, err := enrollAndConfigure(context.Background(), paths, invite, clk, board, stopTheService); err == nil || !strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("a join no gateway took: %v", err)
	}
	if stopped != 0 {
		t.Fatal("a join no gateway took ran beforeBinary: on Windows it would have stopped the running node")
	}
	if _, err := os.Stat(paths.stateDir + "/" + ownerRecordFile); err != nil {
		t.Fatalf("a failed join removed the running install's owner record: %v", err)
	}
	if _, err := os.Stat(paths.envFile); !os.IsNotExist(err) {
		t.Fatalf("a failed join wrote node.env: %v", err)
	}
	board.Gateways = []string{taking.URL}
	if _, err := enrollAndConfigure(context.Background(), paths, invite, clk, board, stopTheService); err != nil || stopped != 1 {
		t.Fatalf("join: %v; beforeBinary ran %d times", err, stopped)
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
