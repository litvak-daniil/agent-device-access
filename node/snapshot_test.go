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

func TestARestorePutsBackTheLayoutOf16b7710ButTheStateItKeeps(t *testing.T) {
	i := newTestInstall(t)
	i.layOutOld(t)
	before := tree(t, i.root)
	prev := filepath.Join(t.TempDir(), "device-access.prev")
	if err := takeSnapshot(prev, i.owned(), "16b7710", time.Unix(1795000000, 0)); err != nil {
		t.Fatal(err)
	}
	i.installNew(t, "the new node")
	afterTheNewNode := tree(t, i.root)
	m, err := restoreSnapshot(prev, i.state)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for path, what := range before {
		if !strings.HasPrefix(path, i.state) {
			want[path] = what
		}
	}
	for path, what := range afterTheNewNode {
		if strings.HasPrefix(path, i.state) {
			want[path] = what
		}
	}
	sameTree(t, "after the restore", tree(t, i.root), want)
	if _, err := os.Lstat(i.binary); !os.IsNotExist(err) {
		t.Errorf("the binary of this layout, which did not exist, is still there: %v", err)
	}
	if m.Version != "16b7710" || m.Taken != "2026-11-18T11:06:40Z" || len(m.Paths) != 5 || m.Paths[0].Exists || !m.Paths[1].Exists || !m.Paths[4].Dir {
		t.Fatalf("the manifest %+v", m)
	}
	if _, err := restoreSnapshot(prev); err != nil {
		t.Fatal(err)
	}
	sameTree(t, "after the restore of everything", tree(t, i.root), before)
}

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
	if want := []string{"1", "2", "3", "4", manifestFile}; !slices.Equal(names, want) {
		t.Fatalf("the snapshot holds %v, want %v", names, want)
	}
}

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
