package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

func invite(t *testing.T, hubURL string) string {
	t.Helper()
	blob, err := wire.Sign(ownerPriv, wire.Invite{V: wire.Version, Typ: "invite", Name: "box",
		OwnerKey: wire.B64(ownerPriv.Public().(ed25519.PublicKey)), Hub: hubURL, HubKey: testHubKey,
		Token: wire.B64(make([]byte, 32)), Kinds: []string{"info", "exec"}, Exp: unixSeconds(time.Now()) + 3600})
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestJoinWithoutAServiceWritesTheConfigAndTheLoginAndKeepsTheNodeKey(t *testing.T) {
	h := newFakeHub(t)
	bodies := make(chan string, 1)
	h.joinReply = func(body string) (int, string) {
		bodies <- body
		return 200, `{"name":"box","email":"device-box-0123abcd@devices.invalid","password":"pw-box"}`
	}
	dir := filepath.Join(t.TempDir(), "state")
	write(t, filepath.Join(dir, nodeKeyFile), wire.B64(nodePriv.Seed()), 0o600)
	var printed []string
	opts := JoinOptions{Dir: dir, NoService: true, HealthAddr: "127.0.0.1:7702"}
	if err := join(context.Background(), invite(t, h.url), func(line string) { printed = append(printed, line) }, opts); err != nil {
		t.Fatal(err)
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(receive(t, bodies, time.Second)), &body); err != nil || body["node_key"] != publicKeyText(nodePriv) ||
		body["token"] != wire.B64(make([]byte, 32)) || len(body) != 2 {
		t.Fatalf("POST /join with %v (%v)", body, err)
	}
	if priv, err := readNodeKey(dir); err != nil || !priv.Equal(nodePriv) {
		t.Fatalf("the node key was replaced: %v", err)
	}
	cfg, err := loadConfig(dir)
	want := Config{Name: "box", OwnerKey: wire.B64(ownerPriv.Public().(ed25519.PublicKey)), Hub: h.url, HubKey: testHubKey,
		Kinds: []string{"info", "exec"}, HealthAddr: "127.0.0.1:7702"}
	if err != nil || cfg.Name != want.Name || cfg.OwnerKey != want.OwnerKey || cfg.Hub != want.Hub || cfg.HubKey != want.HubKey ||
		!slices.Equal(cfg.Kinds, want.Kinds) || cfg.HealthAddr != want.HealthAddr {
		t.Fatalf("node.json %+v (%v); want %+v", cfg, err, want)
	}
	if stored, err := loadLogin(dir); err != nil || stored != (login{Email: "device-box-0123abcd@devices.invalid", Password: "pw-box"}) {
		t.Fatalf("login.json %+v (%v)", stored, err)
	}
	if runtime.GOOS != "windows" {
		for path, mode := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, loginFile): 0o600, filepath.Join(dir, nodeKeyFile): 0o600} {
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
				t.Errorf("%s: %v (%v), want %v", path, info.Mode().Perm(), err, mode)
			}
		}
	}
	if len(printed) != 2 || !strings.Contains(printed[1], "device-access run --dir "+dir) {
		t.Fatalf("join printed %q", printed)
	}
	if _, err := open(dir); err != nil {
		t.Fatalf("run cannot open what join wrote: %v", err)
	}
}

// Join --no-service writes only into its directory: whoever runs the tests, root or not, joins.
func TestJoinWithoutAServiceNeedsNoRoot(t *testing.T) {
	h := newFakeHub(t)
	h.joinReply = func(string) (int, string) {
		return 200, `{"name":"box","email":"device-box-0123abcd@devices.invalid","password":"pw-box"}`
	}
	dir := filepath.Join(t.TempDir(), "state")
	opts := JoinOptions{Dir: dir, NoService: true, HealthAddr: "127.0.0.1:7702"}
	if err := Join(strings.NewReader(invite(t, h.url)+"\n"), func(string) {}, opts); err != nil {
		t.Fatalf("join --no-service as uid %d: %v", os.Geteuid(), err)
	}
	if _, err := open(dir); err != nil {
		t.Fatalf("run cannot open what join wrote: %v", err)
	}
}

func TestARefusedJoinWritesNothing(t *testing.T) {
	h := newFakeHub(t)
	h.joinReply = func(string) (int, string) { return 401, `{"error":"the invite's token is unknown, used or expired"}` }
	dir := filepath.Join(t.TempDir(), "state")
	err := join(context.Background(), invite(t, h.url), func(string) {}, JoinOptions{Dir: dir, NoService: true, HealthAddr: DefaultHealthAddr})
	if err == nil || !strings.Contains(err.Error(), "401: the invite's token is unknown, used or expired") || !strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("a refused join: %v", err)
	}
	for _, name := range []string{configFile, loginFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("a refused join wrote %s: %v", name, err)
		}
	}
}

func TestJoinChecksTheInviteBeforeAnything(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	edited := invite(t, "http://127.0.0.1:9")
	edited = edited[:10] + strings.Map(func(r rune) rune { return r ^ 1 }, edited[10:11]) + edited[11:]
	err := join(context.Background(), edited, func(string) {}, JoinOptions{Dir: dir, NoService: true, HealthAddr: DefaultHealthAddr})
	if err == nil {
		t.Fatal("an edited invite joined")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("a bad invite made the directory: %v", err)
	}
}

func TestAServiceTakesOnlyADirectoryItCanNameWithoutQuoting(t *testing.T) {
	err := join(context.Background(), invite(t, "http://127.0.0.1:9"), func(string) {},
		JoinOptions{Dir: filepath.Join(t.TempDir(), "a dir"), HealthAddr: DefaultHealthAddr})
	if err == nil || !strings.Contains(err.Error(), "cannot hold") {
		t.Fatalf("a directory with a space: %v", err)
	}
}

func TestInstallPathsKeepTheNodeKeyUnlessPurged(t *testing.T) {
	for _, path := range installed.removed {
		if path == installed.stateDir || strings.HasPrefix(installed.stateDir, path+string(os.PathSeparator)) || path == filepath.Join(installed.stateDir, nodeKeyFile) {
			t.Errorf("uninstall removes %s, which holds the node key in %s", path, installed.stateDir)
		}
	}
	for _, path := range []string{installed.binary, filepath.Join(installed.stateDir, loginFile)} {
		if !slices.Contains(installed.removed, path) && !slices.ContainsFunc(installed.removed, func(dir string) bool {
			return strings.HasPrefix(path, dir+string(os.PathSeparator))
		}) {
			t.Errorf("uninstall leaves %s (it removes %v)", path, installed.removed)
		}
	}
	if !slices.Contains(installed.purged, installed.stateDir) {
		t.Errorf("--purge leaves the state %s (it removes %v)", installed.stateDir, installed.purged)
	}
	if DefaultDir != installed.stateDir {
		t.Errorf("join and run default to %s, not to the install's %s", DefaultDir, installed.stateDir)
	}
}

// An upgrade's snapshots hold a copy of the state directory, login.json and its password too.
func TestUninstallRemovesEveryLoginAndKeepsTheNodeKey(t *testing.T) {
	i := newTestInstall(t)
	i.layOutOld(t)
	write(t, filepath.Join(i.state, loginFile), `{"password":"pw-box"}`, 0o600)
	paths := installPaths{binary: i.binary, stateDir: i.state, owned: i.owned(),
		removed: []string{i.binary, filepath.Join(i.state, loginFile)}}
	for _, dir := range []string{paths.prevDir(), paths.swapDir()} {
		if err := takeSnapshot(dir, paths.owned, "v-old", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range paths.uninstalled(false) {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	_ = filepath.WalkDir(filepath.Dir(i.state), func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Name() == loginFile {
			t.Errorf("uninstall leaves %s", path)
		}
		return err
	})
	if _, err := os.Stat(filepath.Join(i.state, nodeKeyFile)); err != nil {
		t.Errorf("uninstall without --purge removed the node key: %v", err)
	}
}

func TestJoinReadsTheInviteAsAShellPipesIt(t *testing.T) {
	const blob = "eyJ2IjozfQ.c2ln"
	for _, piped := range []string{blob, blob + "\n", blob + "\r\n", "\uFEFF" + blob + "\r\n", " \uFEFF" + blob + " \r\n\r\n", "\t" + blob + "\uFEFF\n"} {
		if got, err := inviteText(strings.NewReader(piped)); err != nil || got != blob {
			t.Errorf("stdin %q: %q %v", piped, got, err)
		}
	}
	if got, _ := inviteText(strings.NewReader("a\uFEFFb")); got != "a\uFEFFb" {
		t.Errorf("a mark inside the invite went: %q", got)
	}
}

func TestAJoinThatGetsNoHealthySaysWhyTheLastAttemptFailed(t *testing.T) {
	previous := joinWaitLimit
	joinWaitLimit = time.Second
	defer func() { joinWaitLimit = previous }()
	closed := httptest.NewServer(nil)
	addr := closed.Listener.Addr().String()
	closed.Close()
	if err := waitForHealth(addr, "box", "key"); err == nil || !strings.Contains(err.Error(), "the last attempt:") || !strings.Contains(err.Error(), "connect") {
		t.Fatalf("nobody on the address: %v", err)
	}
	r := newRig(t)
	server := httptest.NewServer(r.node.healthHandler())
	defer server.Close()
	addr = server.Listener.Addr().String()
	if err := waitForHealth(addr, "box", r.node.nodeKey); err == nil || !strings.Contains(err.Error(), "not joined yet") {
		t.Fatalf("a node whose channel is down: %v", err)
	}
	if err := waitForHealth(addr, "box", "another key"); err == nil || !strings.Contains(err.Error(), "another program holds the address") {
		t.Fatalf("another node: %v", err)
	}
	r.node.up.Store(true)
	if err := waitForHealth(addr, "box", r.node.nodeKey); err != nil {
		t.Fatalf("a healthy node: %v", err)
	}
}

func TestAFailedCopyOfTheBinaryLeavesTheInstalledOne(t *testing.T) {
	target := filepath.Join(t.TempDir(), "bin", "device-access")
	write(t, target, "the installed binary", 0o755)
	replaced := 0
	replace := func(staged, target string) error { replaced++; return os.Rename(staged, target) }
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
	if err := installBinary(target, replace); err != nil || replaced != 1 {
		t.Fatalf("a good install: %v, replace ran %d times", err, replaced)
	}
	if got, _ := os.ReadFile(target); string(got) == "the installed binary" {
		t.Fatal("the binary was not replaced")
	}
}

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
	first := filepath.Join(dir, "fresh", "device-access.exe")
	write(t, filepath.Join(dir, "staged"), "first", 0o755)
	if err := os.MkdirAll(filepath.Dir(first), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := replaceMovingAside(filepath.Join(dir, "staged"), first); err != nil {
		t.Fatalf("a first install: %v", err)
	}
}
