package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWriteReplacesTheFile: the new content replaces the old, also when a crash left a longer temp file, and no temp
// file stays. The mode is atomicfile_unix_test.go's: Windows keeps only a read-only bit.
func TestWriteReplacesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-access-node.service")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".tmp", []byte("left by a crash, longer than the new content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(path); string(content) != "new" {
		t.Fatalf("the file holds %q, want \"new\"", content)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("a write left %s.tmp: %v", path, err)
	}
}

// TestAFailedRenameLeavesNoTempFile: the temp file is whole, but the rename over the target fails (here the target is
// a directory); the temp file goes.
func TestAFailedRenameLeavesNoTempFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_devices")
	if err := os.MkdirAll(filepath.Join(path, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("new"), 0o600); err == nil {
		t.Fatal("a rename over a directory succeeded")
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("a failed rename left %s.tmp: %v", path, err)
	}
}
