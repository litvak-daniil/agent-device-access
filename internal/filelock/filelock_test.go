//go:build unix || windows

package filelock

import (
	"os"
	"path/filepath"
	"testing"
)

// TestASecondOpenOfTheFileDoesNotTakeTheLock: the lock is the open file's, so a second open fails to take it until
// the first lets go.
func TestASecondOpenOfTheFileDoesNotTakeTheLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	open := func() *os.File {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { file.Close() })
		return file
	}
	first, second := open(), open()
	if locked, err := TryLock(first); err != nil || !locked {
		t.Fatalf("the first lock: %v %v", locked, err)
	}
	if locked, err := TryLock(second); err != nil || locked {
		t.Fatalf("the second lock while the first holds it: %v %v", locked, err)
	}
	if err := Unlock(first); err != nil {
		t.Fatal(err)
	}
	if err := Lock(second); err != nil {
		t.Fatalf("after the unlock: %v", err)
	}
	if err := Unlock(second); err != nil {
		t.Fatal(err)
	}
}
