//go:build unix

package node

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// sixtyKiBCommand prints 61,440 bytes, more than one answer piece (link_test.go).
const sixtyKiBCommand = "head -c 61440 /dev/zero | tr '\\000' a"

func TestExecReturnsCombinedOutputAndExitCode(t *testing.T) {
	r := newRig(t)
	answer := r.exec("x1", map[string]any{"cmd": "echo out; echo err >&2; pwd; exit 3"})
	if answer.Decision != "accepted" || answer.ExitCode == nil || *answer.ExitCode != 3 {
		t.Fatalf("answer %+v, want accepted with exit code 3", answer)
	}
	if answer.Output != "out\nerr\n/\n" {
		t.Fatalf("output %q, want stdout and stderr combined and the working directory /", answer.Output)
	}
}

func TestExecShellKilledBySignalReports128PlusSignal(t *testing.T) {
	r := newRig(t)
	answer := r.exec("x2", map[string]any{"cmd": "kill -9 $$"})
	if answer.ExitCode == nil || *answer.ExitCode != 128+9 {
		t.Fatalf("answer %+v, want exit code 137", answer)
	}
}

func TestExecTimeoutKillsTheProcessGroup(t *testing.T) {
	r := newRig(t)
	marker := filepath.Join(t.TempDir(), "survived")
	started := time.Now()
	// The background child would write the marker after 2 s if the group kill missed it.
	answer := r.exec("x3", map[string]any{"cmd": "(sleep 2; touch " + marker + ") & echo started; sleep 30", "timeout_s": 1})
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("a 1 s timeout took %v", elapsed)
	}
	if answer.Decision != "interrupted" || answer.Reason != "timed out" || answer.ExitCode != nil || answer.Output != "started\n" {
		t.Fatalf("answer %+v, want interrupted / timed out with the output so far", answer)
	}
	time.Sleep(3 * time.Second)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("a child of the timed-out command kept running: %v", err)
	}
}

func TestExecKeepsTheTailOfLongOutput(t *testing.T) {
	r := newRig(t)
	answer := r.exec("x4", map[string]any{"cmd": "head -c 70000 /dev/zero | tr '\\000' a; echo END"})
	header := "[device-access: output cut to its last 65536 of 70004 bytes]\n"
	if !strings.HasPrefix(answer.Output, header) || !strings.HasSuffix(answer.Output, "aaaEND\n") {
		t.Fatalf("output starts %q and ends %q", answer.Output[:60], answer.Output[len(answer.Output)-10:])
	}
	if len(answer.Output) != len(header)+execOutputLimit {
		t.Fatalf("output is %d bytes, want the header plus %d", len(answer.Output), execOutputLimit)
	}
}

func TestExecBackgroundChildDoesNotHoldTheAnswer(t *testing.T) {
	r := newRig(t)
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	t.Cleanup(func() { // the child outlives the order by design: end it, or it runs on after the test
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	started := time.Now()
	answer := r.exec("x5", map[string]any{"cmd": "sleep 20 & echo $! > '" + pidFile + "'; echo done"})
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Fatalf("the answer waited %v for a background child", elapsed)
	}
	if answer.Decision != "accepted" || answer.ExitCode == nil || *answer.ExitCode != 0 || answer.Output != "done\n" {
		t.Fatalf("answer %+v", answer)
	}
}
