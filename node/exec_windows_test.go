//go:build windows

package node

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The exec kind on Windows: `cmd.exe /S /C "<cmd>"`, whose echo ends each line with CRLF. These tests first ran on
// GitHub's windows-latest runner.

// sixtyKiBCommand prints 61,440 bytes, more than one answer piece (link_test.go): 60 lines of 1,022 a and CRLF.
var sixtyKiBCommand = "for /L %i in (1,1,60) do @echo " + strings.Repeat("a", 1022)

func TestExecReturnsCombinedOutputAndExitCode(t *testing.T) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t)
	answer := r.exec("x1", map[string]any{"cmd": "echo out& echo err>&2& cd& exit /b 3"})
	if answer.Decision != "accepted" || answer.ExitCode == nil || *answer.ExitCode != 3 {
		t.Fatalf("answer %+v, want accepted with exit code 3", answer)
	}
	if want := "out\r\nerr\r\n" + driveRoot(system) + "\r\n"; answer.Output != want {
		t.Fatalf("output %q, want stdout and stderr combined and the working directory: %q", answer.Output, want)
	}
}

// TestExecPassesTheCommandToCmdUnchanged: quotes, runs of spaces and a quoted & reach cmd.exe as the order wrote them
// (os/exec's own quoting would put a backslash before each quote).
func TestExecPassesTheCommandToCmdUnchanged(t *testing.T) {
	r := newRig(t)
	answer := r.exec("x2", map[string]any{"cmd": `echo "two  spaces" "a&b|c"`})
	if answer.Decision != "accepted" || answer.Output != `"two  spaces" "a&b|c"`+"\r\n" {
		t.Fatalf("answer %+v", answer)
	}
}

// TestExecTimeoutKillsTheProcessTree: the timeout ends cmd.exe and the cmd.exe it started, which would write the marker
// after about 2 s (ping -n 3 waits a second between its pings) if only the first one were killed.
func TestExecTimeoutKillsTheProcessTree(t *testing.T) {
	r := newRig(t)
	marker := filepath.Join(t.TempDir(), "survived")
	started := time.Now()
	answer := r.exec("x3", map[string]any{"cmd": `echo started& cmd /c "ping -n 3 127.0.0.1 >NUL& echo late>"` + marker + `""`, "timeout_s": 1})
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("a 1 s timeout took %v", elapsed)
	}
	if answer.Decision != "interrupted" || answer.Reason != "timed out" || answer.ExitCode != nil || answer.Output != "started\r\n" {
		t.Fatalf("answer %+v, want interrupted / timed out with the output so far", answer)
	}
	time.Sleep(3 * time.Second)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("a child of the timed-out command kept running: %v", err)
	}
}

func TestExecKeepsTheTailOfLongOutput(t *testing.T) {
	r := newRig(t)
	// 700 lines of 99 a and CRLF, then END and CRLF: 70,705 bytes.
	answer := r.exec("x4", map[string]any{"cmd": "(for /L %i in (1,1,700) do @echo " + strings.Repeat("a", 99) + ")& echo END"})
	header := "[device-access: output cut to its last 65536 of 70705 bytes]\n"
	if !strings.HasPrefix(answer.Output, header) || !strings.HasSuffix(answer.Output, "aaa\r\nEND\r\n") {
		t.Fatalf("output %+v", answer)
	}
	if len(answer.Output) != len(header)+execOutputLimit {
		t.Fatalf("output is %d bytes, want the header plus %d", len(answer.Output), execOutputLimit)
	}
}

// TestExecBackgroundChildDoesNotHoldTheAnswer: ping, started in the background, holds the output pipe through its
// stderr (only its stdout goes to NUL) for 19 s; the answer comes execPipeWait after cmd.exe exits.
func TestExecBackgroundChildDoesNotHoldTheAnswer(t *testing.T) {
	r := newRig(t)
	// The child outlives the order by design: end it, or it runs on after the test (this ping is the only one a test
	// starts).
	t.Cleanup(func() { _ = exec.Command("taskkill", "/F", "/IM", "ping.exe").Run() })
	started := time.Now()
	answer := r.exec("x5", map[string]any{"cmd": "start /b ping -n 20 127.0.0.1 >NUL& echo done"})
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Fatalf("the answer waited %v for a background child", elapsed)
	}
	if answer.Decision != "accepted" || answer.ExitCode == nil || *answer.ExitCode != 0 || answer.Output != "done\r\n" {
		t.Fatalf("answer %+v", answer)
	}
}
