//go:build unix

package atomicfile

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// noGrowthPath names the file that a child process of the test binary writes while it may not write a byte to any
// file (RLIMIT_FSIZE 0). A child, because the limit holds for the whole process: in the parent it would also cut the
// testing package's own log of opened files, whenever its buffer flushes inside the window.
const noGrowthPath = "DEVICE_ACCESS_TEST_NO_GROWTH_PATH"

func TestMain(m *testing.M) {
	if path := os.Getenv(noGrowthPath); path != "" {
		os.Exit(writeWithoutFileGrowth(path))
	}
	os.Exit(m.Run())
}

// writeWithoutFileGrowth exits 0 when the write failed, as it must under the limit, and 1 otherwise.
func writeWithoutFileGrowth(path string) int {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	limit.Cur = 0
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if err := Write(path, []byte("new"), 0o644); err == nil {
		fmt.Fprintln(os.Stderr, "the write did not fail under RLIMIT_FSIZE 0")
		return 1
	}
	return 0
}

// TestWriteGivesTheModeAskedFor: the file gets the mode asked for, also when a crash left a temp file with another
// mode.
func TestWriteGivesTheModeAskedFor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-access-node.service")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".tmp", []byte("left by a crash"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("the file has mode %v, want 0644", info.Mode().Perm())
	}
}

// TestAFailedWriteKeepsTheOldFileAndLeavesNoTempFile: the device's binary, env file and unit, its state files and the
// CLI's files are written this way; a write that fails leaves the old file and no .tmp next to it.
func TestAFailedWriteKeepsTheOldFileAndLeavesNoTempFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-access-node.service")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^$")
	child.Env = append(os.Environ(), noGrowthPath+"="+path)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("the write under RLIMIT_FSIZE 0: %v\n%s", err, output)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("a failed write left %s.tmp: %v", path, err)
	}
	if kept, _ := os.ReadFile(path); string(kept) != "old" {
		t.Fatalf("the old file became %q", kept)
	}
}
