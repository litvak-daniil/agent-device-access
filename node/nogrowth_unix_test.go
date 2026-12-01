//go:build unix

package node

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// noGrowthStep and noGrowthDir name a step that a child process of the test binary runs while it may not write a byte
// to any file (RLIMIT_FSIZE 0). A child, because the limit holds for the whole process: in the parent it would also
// cut the testing package's own log of opened files, whenever its buffer flushes inside the window.
const (
	noGrowthStep = "DEVICE_ACCESS_TEST_NO_GROWTH_STEP"
	noGrowthDir  = "DEVICE_ACCESS_TEST_NO_GROWTH_DIR"
)

func TestMain(m *testing.M) {
	if step := os.Getenv(noGrowthStep); step != "" {
		os.Exit(runNoGrowthStep(step, os.Getenv(noGrowthDir)))
	}
	os.Exit(m.Run())
}

// runNoGrowthStep exits 0 when the step's write failed, as it must under the limit, and 1 otherwise.
func runNoGrowthStep(step, dir string) int {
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
	var err error
	switch step {
	case "key":
		_, err = loadOrCreateKey(dir)
	default:
		fmt.Fprintf(os.Stderr, "unknown step %q\n", step)
		return 2
	}
	if err == nil {
		fmt.Fprintln(os.Stderr, "the write did not fail under RLIMIT_FSIZE 0")
		return 1
	}
	return 0
}

func runWithoutFileGrowth(t *testing.T, step, dir string) {
	t.Helper()
	child := exec.Command(os.Args[0], "-test.run=^$")
	child.Env = append(os.Environ(), noGrowthStep+"="+step, noGrowthDir+"="+dir)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("step %s under RLIMIT_FSIZE 0: %v\n%s", step, err, output)
	}
}

// TestAKeyWriteCutShortLeavesNoKeyFile: a node key whose write fails leaves no node-key.txt, so the next start makes
// a key instead of failing forever on an empty file.
func TestAKeyWriteCutShortLeavesNoKeyFile(t *testing.T) {
	dir := t.TempDir()
	runWithoutFileGrowth(t, "key", dir)
	if _, err := os.Stat(filepath.Join(dir, nodeKeyFile)); !os.IsNotExist(err) {
		t.Fatalf("a cut write left %s: %v", nodeKeyFile, err)
	}
	priv, err := loadOrCreateKey(dir)
	if err != nil {
		t.Fatalf("the next start: %v", err)
	}
	again, err := loadOrCreateKey(dir)
	if err != nil || !again.Equal(priv) {
		t.Fatalf("the key is not kept: %v", err)
	}
}
