package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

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

func TestWriteDoesNotShareATempFileWithAnotherWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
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

// On Windows os.Open does not share delete access, so a rename over the file fails until the reader closes it.
func TestWriteReplacesAFileThatAReaderHoldsOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "answers.jsonl")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		time.Sleep(100 * time.Millisecond)
		reader.Close()
	}()
	t.Cleanup(func() { <-closed }) // before t.TempDir's cleanup: Windows does not remove an open file
	if err := Write(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(path); string(content) != "new" {
		t.Fatalf("the file holds %q, want \"new\"", content)
	}
	assertOnlyTheFile(t, path)
}

func TestAFailedRenameLeavesNoTempFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.MkdirAll(filepath.Join(path, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("new"), 0o600); err == nil {
		t.Fatal("a rename over a directory succeeded")
	}
	assertOnlyTheFile(t, path)
}
