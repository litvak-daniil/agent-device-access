package node

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// testInstall is an install laid out under a temporary directory, with the paths an upgrade owns on Linux: the binary
// of this layout, the binary of 16b7710's, the unit file, the directory of node.env, and the state.
type testInstall struct {
	root, binary, legacy, unit, config, env, state string
}

func newTestInstall(t *testing.T) testInstall {
	root := t.TempDir()
	return testInstall{
		root: root, binary: filepath.Join(root, "bin", "device-access"), legacy: filepath.Join(root, "bin", "device-access-node"),
		unit: filepath.Join(root, "systemd", "device-access-node.service"), config: filepath.Join(root, "etc", "device-access"),
		env: filepath.Join(root, "etc", "device-access", "node.env"), state: filepath.Join(root, "lib", "device-access"),
	}
}

func (i testInstall) owned() []string { return []string{i.binary, i.legacy, i.unit, i.config, i.state} }

// layOutOld writes the install as the node of 16b7710 left it: its binary under the old name, the unit running it,
// node.env in a 0700 directory, the state in a 0700 directory (with a directory inside, to see the copy go deep);
// no binary under this layout's name.
func (i testInstall) layOutOld(t *testing.T) {
	t.Helper()
	write(t, i.legacy, "the node of 16b7710", 0o755)
	write(t, i.unit, "ExecStart="+i.legacy+" run\n", 0o644)
	mkdir(t, i.config, 0o700)
	write(t, i.env, "NODE_NAME=box\n", 0o600)
	mkdir(t, i.state, 0o700)
	write(t, filepath.Join(i.state, nodeKeyFile), "seed", 0o600)
	write(t, filepath.Join(i.state, "answers.jsonl"), "{\"order_id\":\"1\"}\n", 0o600)
	mkdir(t, filepath.Join(i.state, "inside"), 0o700)
	write(t, filepath.Join(i.state, "inside", "kept.txt"), "deep", 0o644)
}

// installNew does what an upgrade does to the files: the binary of this layout, a unit running it, the old binary
// gone; and what the new node does to its state.
func (i testInstall) installNew(t *testing.T, content string) {
	t.Helper()
	write(t, i.binary, content, 0o755)
	write(t, i.unit, "ExecStart="+i.binary+" run\n", 0o644)
	if err := os.Remove(i.legacy); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	write(t, filepath.Join(i.state, publishedFile), "1795000000000000", 0o600)
	write(t, filepath.Join(i.state, "answers.jsonl"), "{\"order_id\":\"1\"}\n{\"order_id\":\"2\"}\n", 0o600)
	if err := os.Chmod(i.env, 0o644); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, content string, mode fs.FileMode) {
	t.Helper()
	mkdir(t, filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // past the umask
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// tree is every path under root with what it is: a directory or a file with its content, and the permission bits
// where the OS keeps them (Windows keeps only a read-only bit).
func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	found := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		mode := ""
		if runtime.GOOS != "windows" {
			mode = fmt.Sprintf(" %o", info.Mode().Perm())
		}
		if entry.IsDir() {
			found[path] = "dir" + mode
			return nil
		}
		content, err := os.ReadFile(path)
		found[path] = "file" + mode + " " + string(content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func sameTree(t *testing.T, what string, got, want map[string]string) {
	t.Helper()
	if maps.Equal(got, want) {
		return
	}
	for _, path := range slices.Sorted(maps.Keys(want)) {
		if got[path] != want[path] {
			t.Errorf("%s: %s is %q, want %q", what, path, got[path], want[path])
		}
	}
	for _, path := range slices.Sorted(maps.Keys(got)) {
		if _, wanted := want[path]; !wanted {
			t.Errorf("%s: %s is there (%q), and was not", what, path, got[path])
		}
	}
}

// TestARestorePutsBackTheLayoutOf16b7710Exactly: an upgrade of an install of 16b7710 that did not take puts back
// every file and directory with its content and mode, and removes what did not exist before: the binary of this
// layout and the state files the new node wrote.
func TestARestorePutsBackTheLayoutOf16b7710Exactly(t *testing.T) {
	i := newTestInstall(t)
	i.layOutOld(t)
	before := tree(t, i.root)
	prev := filepath.Join(t.TempDir(), "device-access.prev")
	if err := takeSnapshot(prev, i.owned(), "16b7710", time.Unix(1795000000, 0)); err != nil {
		t.Fatal(err)
	}
	i.installNew(t, "the new node")
	m, err := restoreSnapshot(prev)
	if err != nil {
		t.Fatal(err)
	}
	sameTree(t, "after the restore", tree(t, i.root), before)
	if _, err := os.Lstat(i.binary); !os.IsNotExist(err) {
		t.Errorf("the binary of this layout, which did not exist, is still there: %v", err)
	}
	if m.Version != "16b7710" || m.Taken != "2026-11-18T11:06:40Z" || len(m.Paths) != 5 || m.Paths[0].Exists || !m.Paths[1].Exists || !m.Paths[4].Dir {
		t.Fatalf("the manifest %+v", m)
	}
}

// TestASwapTwiceReturnsToTheNewerInstall: rollback swaps the install with the snapshot, keeping the running node's
// state (its answers, so that no order answered since the upgrade runs again), so a second rollback runs the newer
// install again; each time the snapshot names the version it holds.
func TestASwapTwiceReturnsToTheNewerInstall(t *testing.T) {
	i := newTestInstall(t)
	i.layOutOld(t)
	older := tree(t, i.root)
	dir := t.TempDir()
	prev, swap := filepath.Join(dir, "state.prev"), filepath.Join(dir, "state.swap")
	if err := takeSnapshot(prev, i.owned(), "16b7710", time.Now()); err != nil {
		t.Fatal(err)
	}
	i.installNew(t, "node v0.8.0")
	newer := tree(t, i.root)

	rollback := func(running string) manifest {
		t.Helper()
		if err := takeSnapshot(swap, i.owned(), running, time.Now()); err != nil {
			t.Fatal(err)
		}
		m, err := restoreSnapshot(prev, i.state)
		if err != nil {
			t.Fatal(err)
		}
		if err := replaceDir(swap, prev); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// withStateOf is the install of files with the state directory as it is in state.
	withStateOf := func(files, state map[string]string) map[string]string {
		merged := map[string]string{}
		for path, what := range files {
			if !strings.HasPrefix(path, i.state) {
				merged[path] = what
			}
		}
		for path, what := range state {
			if strings.HasPrefix(path, i.state) {
				merged[path] = what
			}
		}
		return merged
	}
	if m := rollback("v0.8.0"); m.Version != "16b7710" {
		t.Fatalf("the first rollback put back %q", m.Version)
	}
	sameTree(t, "after the first rollback", tree(t, i.root), withStateOf(older, newer))
	write(t, filepath.Join(i.state, "answers.jsonl"), "{\"order_id\":\"1\"}\n{\"order_id\":\"2\"}\n{\"order_id\":\"3\"}\n", 0o600)
	answeredByTheOlder := tree(t, i.root)
	if m := rollback("16b7710"); m.Version != "v0.8.0" {
		t.Fatalf("the second rollback put back %q", m.Version)
	}
	sameTree(t, "after the second rollback", tree(t, i.root), withStateOf(newer, answeredByTheOlder))
	if _, err := os.Lstat(swap); !os.IsNotExist(err) {
		t.Fatalf("the swap stays: %v", err)
	}
}

// TestACutSnapshotIsNoSnapshot: the manifest is written last, so a snapshot a crash cut before it is refused, and the
// install stays as it is.
func TestACutSnapshotIsNoSnapshot(t *testing.T) {
	i := newTestInstall(t)
	i.layOutOld(t)
	prev := filepath.Join(t.TempDir(), "state.prev")
	if err := takeSnapshot(prev, i.owned(), "16b7710", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(prev, manifestFile)); err != nil {
		t.Fatal(err)
	}
	i.installNew(t, "the new node")
	changed := tree(t, i.root)
	if _, err := restoreSnapshot(prev); err == nil || !strings.Contains(err.Error(), "no snapshot in "+prev) {
		t.Fatalf("a cut snapshot: %v", err)
	}
	sameTree(t, "after a refused restore", tree(t, i.root), changed)
}

// TestASnapshotReplacesTheOneBefore: what an earlier snapshot held does not stay in the next one.
func TestASnapshotReplacesTheOneBefore(t *testing.T) {
	i := newTestInstall(t)
	i.layOutOld(t)
	prev := filepath.Join(t.TempDir(), "state.prev")
	write(t, filepath.Join(prev, "9"), "left by an earlier snapshot", 0o600)
	if err := takeSnapshot(prev, i.owned(), "16b7710", time.Now()); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	entries, err := os.ReadDir(prev)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	// 0, the binary of this layout, did not exist.
	if want := []string{"1", "2", "3", "4", manifestFile}; !slices.Equal(names, want) {
		t.Fatalf("the snapshot holds %v, want %v", names, want)
	}
}

// TestPathSizeCountsTheFiles: the free-space check counts what a snapshot copies.
func TestPathSizeCountsTheFiles(t *testing.T) {
	i := newTestInstall(t)
	i.layOutOld(t)
	size, err := pathSize(i.state)
	if want := int64(len("seed") + len("{\"order_id\":\"1\"}\n") + len("deep")); err != nil || size != want {
		t.Fatalf("size %d (%v), want %d", size, err, want)
	}
	if size, err := pathSize(i.binary); err != nil || size != 0 {
		t.Fatalf("a missing path: %d %v", size, err)
	}
}
