//go:build unix

package node

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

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

func TestAStopKillsTheProcessGroupOfTheRunningCommand(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "survived")
	ctx, stop := context.WithCancel(context.Background())
	time.AfterFunc(500*time.Millisecond, stop)
	result := runExec(ctx, execArgs{cmd: "(sleep 2; touch " + marker + ") & echo started; sleep 30", timeoutS: 60})
	if result.decision != "interrupted" || result.reason != stoppedWhileRunning || result.output != "started\n" {
		t.Fatalf("outcome %+v, want interrupted / %s with the output so far", result, stoppedWhileRunning)
	}
	time.Sleep(3 * time.Second)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("a child of the stopped command kept running: %v", err)
	}
}

func TestExecKeepsTheTailOfLongOutput(t *testing.T) {
	r := newRig(t)
	answer := r.exec("x4", map[string]any{"cmd": "head -c 70000 /dev/zero | tr '\\000' a; echo END"})
	header := fmt.Sprintf("[device-access: output cut to its last %d of 70004 bytes]\n", execOutputLimit)
	if !strings.HasPrefix(answer.Output, header) || !strings.HasSuffix(answer.Output, "aaaEND\n") {
		t.Fatalf("output starts %q and ends %q", answer.Output[:60], answer.Output[len(answer.Output)-10:])
	}
	if len(answer.Output) != len(header)+execOutputLimit {
		t.Fatalf("output is %d bytes, want the header plus %d", len(answer.Output), execOutputLimit)
	}
}

// JSON writes a NUL byte as 6 ("\u0000"); the longest sender is a member and an agent of 64 characters each.
func TestTheSignedAnswerOfTheWorstOutputFitsNodeAnswer(t *testing.T) {
	r := newRig(t)
	row := signed(t, ownerPriv, order("zeros", func(o *wire.Order) {
		o.Sub = strings.Repeat("m", 64) + "/" + strings.Repeat("a", 64)
		o.Kind, o.Args = "exec", map[string]json.RawMessage{"cmd": json.RawMessage(`"head -c 70000 /dev/zero"`)}
	}))
	blob, err := r.node.process(context.Background(), row)
	if err != nil {
		t.Fatal(err)
	}
	if len(blob) > wire.MaxAnswerBytes {
		t.Fatalf("the signed answer is %d bytes; node_answer takes at most %d", len(blob), wire.MaxAnswerBytes)
	}
	header := fmt.Sprintf("[device-access: output cut to its last %d of 70000 bytes]\n", execOutputLimit)
	if answer := openAnswer(t, blob); answer.Output != header+strings.Repeat("\x00", execOutputLimit) {
		t.Fatalf("the output starts %q and is %d bytes", answer.Output[:60], len(answer.Output))
	}
}

func TestExecBackgroundChildDoesNotHoldTheAnswer(t *testing.T) {
	r := newRig(t)
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	t.Cleanup(func() {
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
