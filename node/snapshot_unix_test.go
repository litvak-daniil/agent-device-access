//go:build unix

package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestASnapshotRefusesALink: an install holds regular files and directories only; a link in it is not copied as the
// file it points to, but fails the snapshot loud, before the upgrade changes anything.
func TestASnapshotRefusesALink(t *testing.T) {
	i := newTestInstall(t)
	i.layOutOld(t)
	if err := os.Symlink("/etc/passwd", filepath.Join(i.state, "link")); err != nil {
		t.Fatal(err)
	}
	err := takeSnapshot(filepath.Join(t.TempDir(), "state.prev"), i.owned(), "16b7710", time.Now())
	if err == nil || !strings.Contains(err.Error(), "is neither a regular file nor a directory") {
		t.Fatalf("a link in the state: %v", err)
	}
}

// TestAFailedSnapshotKeepsThePreviousOne: the new snapshot is built beside the old (<dir>.new) and moved in whole, so a
// snapshot that fails leaves the rollback point there, whole.
func TestAFailedSnapshotKeepsThePreviousOne(t *testing.T) {
	i := newTestInstall(t)
	i.layOutOld(t)
	prev := filepath.Join(t.TempDir(), "state.prev")
	if err := takeSnapshot(prev, i.owned(), "16b7710", time.Now()); err != nil {
		t.Fatal(err)
	}
	before := tree(t, prev)
	if err := os.Symlink("/etc/passwd", filepath.Join(i.state, "link")); err != nil {
		t.Fatal(err)
	}
	if err := takeSnapshot(prev, i.owned(), "v0.8.0", time.Now()); err == nil {
		t.Fatal("a snapshot of an install with a link succeeded")
	}
	sameTree(t, "the snapshot after the failed one", tree(t, prev), before)
	if m, err := readManifest(prev); err != nil || m.Version != "16b7710" {
		t.Fatalf("the manifest: %+v %v", m, err)
	}
	if _, err := os.Lstat(prev + ".new"); !os.IsNotExist(err) {
		t.Fatalf("the half-built snapshot stays: %v", err)
	}
}

// TestAFailedRestoreOfADirectoryLeavesItAsItWas: the copy is made beside the directory and moved in whole, so a
// restore that fails midway does not leave a directory without the node key or node.env.
func TestAFailedRestoreOfADirectoryLeavesItAsItWas(t *testing.T) {
	i := newTestInstall(t)
	i.layOutOld(t)
	prev := filepath.Join(t.TempDir(), "state.prev")
	if err := takeSnapshot(prev, i.owned(), "16b7710", time.Now()); err != nil {
		t.Fatal(err)
	}
	i.installNew(t, "the new node")
	// The snapshot's copy of the config directory (path 3) has a link in it: the restore copies node.env, then fails.
	if err := os.Symlink("/etc/passwd", filepath.Join(prev, "3", "zz-link")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(i.config, "extra"), "added by the new node", 0o600)
	changed := tree(t, i.root)
	if _, err := restoreSnapshot(prev, i.state); err == nil || !strings.Contains(err.Error(), "is neither a regular file nor a directory") {
		t.Fatalf("a restore with a link in the copy: %v", err)
	}
	// Everything the failing path owned is as it was; the rest was put back.
	after := tree(t, i.root)
	for path, what := range changed {
		if strings.HasPrefix(path, i.config) && after[path] != what {
			t.Errorf("%s is %q after the failed restore, was %q", path, after[path], what)
		}
	}
	for _, leftover := range []string{i.config + ".restore", i.config + ".replaced"} {
		if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
			t.Errorf("%s stays: %v", leftover, err)
		}
	}
}
