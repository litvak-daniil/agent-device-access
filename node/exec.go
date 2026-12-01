package node

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	execDefaultTimeoutS = 60
	execMaxTimeoutS     = 600
	execOutputLimit     = 64 << 10
	// After the shell exits, a background child may still hold the output pipe; the answer waits this long for it.
	execPipeWait = time.Second
)

type execArgs struct {
	cmd      string
	timeoutS int
}

// parseExecArgs reads {"cmd": string, "timeout_s": int}; timeout_s may be absent (then 60), never null.
func parseExecArgs(args map[string]json.RawMessage) (execArgs, bool) {
	parsed := execArgs{timeoutS: execDefaultTimeoutS}
	if json.Unmarshal(args["cmd"], &parsed.cmd) != nil || parsed.cmd == "" {
		return parsed, false
	}
	raw, given := args["timeout_s"]
	if !given {
		return parsed, true
	}
	var timeoutS *int
	if json.Unmarshal(raw, &timeoutS) != nil || timeoutS == nil || *timeoutS < 1 || *timeoutS > execMaxTimeoutS {
		return parsed, false
	}
	parsed.timeoutS = *timeoutS
	return parsed, true
}

// runExec runs `/bin/sh -c cmd` in its own process group, in "/", with stdin from /dev/null. On timeout the whole
// group is killed and the order is answered "interrupted" with the reason "timed out".
func runExec(args execArgs) outcome {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(args.timeoutS)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", args.cmd)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var timedOut atomic.Bool
	cmd.Cancel = func() error {
		timedOut.Store(true)
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = execPipeWait
	output := &tailBuffer{limit: execOutputLimit}
	cmd.Stdout, cmd.Stderr = output, output

	// The error is not needed: a non-zero exit and a pipe held past execPipeWait both leave ProcessState set.
	runErr := cmd.Run()
	if cmd.ProcessState == nil {
		return outcome{decision: "refused", reason: "cannot start /bin/sh", output: runErr.Error()}
	}
	if timedOut.Load() {
		return outcome{decision: "interrupted", reason: "timed out", output: output.text()}
	}
	code := exitCode(cmd.ProcessState)
	return outcome{decision: "accepted", output: output.text(), exitCode: &code}
}

// exitCode is the shell's exit status, or 128 + the signal number when a signal ended the shell (the shell's own
// convention for its children).
func exitCode(state *os.ProcessState) int {
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return state.ExitCode()
}

// tailBuffer keeps the last `limit` bytes written to it and counts all of them. os/exec calls Write from one
// goroutine at a time when Stdout and Stderr are the same writer.
type tailBuffer struct {
	limit int
	buf   []byte
	total int64
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.total += int64(len(p))
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.limit; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
	}
	return len(p), nil
}

// text is the kept tail, headed by a line that says how much was cut when the output was longer than the limit.
func (t *tailBuffer) text() string {
	if t.total <= int64(t.limit) {
		return string(t.buf)
	}
	return fmt.Sprintf("[device-access: output cut to its last %d of %d bytes]\n", len(t.buf), t.total) + string(t.buf)
}
