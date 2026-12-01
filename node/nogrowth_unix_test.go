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

// A child process: RLIMIT_FSIZE holds for the whole process and would also cut the testing package's log.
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
