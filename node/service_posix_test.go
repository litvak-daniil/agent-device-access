//go:build darwin || linux

package node

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPresentTellsAMissingFileFromOneThatCannotBeExamined: only a missing definition file means "not installed".
func TestPresentTellsAMissingFileFromOneThatCannotBeExamined(t *testing.T) {
	dir := t.TempDir()
	unit := filepath.Join(dir, "x.service")
	if found, err := present(unit); found || err != nil {
		t.Fatalf("a missing file: %v %v", found, err)
	}
	write(t, unit, "[Unit]", 0o644)
	if found, err := present(unit); !found || err != nil {
		t.Fatalf("a file: %v %v", found, err)
	}
	if os.Geteuid() == 0 {
		return // root opens every directory
	}
	mkdir(t, filepath.Join(dir, "closed"), 0o000)
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "closed"), 0o700) })
	if found, err := present(filepath.Join(dir, "closed", "x.service")); found || err == nil {
		t.Fatalf("a directory nobody may open: %v %v", found, err)
	}
}
