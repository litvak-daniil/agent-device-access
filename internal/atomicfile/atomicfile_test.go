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
	assertOnlyTheFile(t, path)
}

// assertOnlyTheFile: the directory of path holds path, a left-over path+".tmp" of a crash, and nothing else.
func assertOnlyTheFile(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if name := filepath.Join(filepath.Dir(path), entry.Name()); name != path && name != path+".tmp" {
			t.Errorf("a write left %s", name)
		}
	}
}

// TestWriteDoesNotShareATempFileWithAnotherWriter: a file named path+".tmp" that is another hard link to a file a
// second writer holds open is not written through: each Write has a temp file of its own, so two writers of one
// path never share an inode and never mix their bytes.
func TestWriteDoesNotShareATempFileWithAnotherWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known_devices")
	other := filepath.Join(dir, "the-other-writers-file")
	if err := os.WriteFile(other, []byte("the other writer's bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(other, path+".tmp"); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	if err := Write(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(other); string(content) != "the other writer's bytes" {
		t.Fatalf("the write went through the shared temp file: %q", content)
	}
	if content, _ := os.ReadFile(path); string(content) != "new" {
		t.Fatalf("the file holds %q", content)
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
	assertOnlyTheFile(t, path)
}
