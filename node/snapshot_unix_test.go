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
