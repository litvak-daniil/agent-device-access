package node

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"time"
)

const (
	execDefaultTimeoutS = 60
	execMaxTimeoutS     = 600
	// The signed answer is b64 of JSON, which writes a byte as at most 6 ("\u0000"): 30 KiB fits wire.MaxAnswerBytes.
	execOutputLimit = 30 << 10
	// A background child may hold the output pipe after the shell exits; the answer waits this long for it.
	execPipeWait = time.Second
)

type execArgs struct {
	cmd      string
	timeoutS int
}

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

// state is nil only when the shell did not start.
type shellRun struct {
	state  *os.ProcessState
	err    error
	killed bool
}

// runExec runs the command until it ends, its timeout or ctx ends, the node's stop.
func runExec(ctx context.Context, args execArgs) outcome {
	limited, cancel := context.WithTimeout(ctx, time.Duration(args.timeoutS)*time.Second)
	defer cancel()
	output := &tailBuffer{limit: execOutputLimit}
	run := runShell(limited, args.cmd, output)
	switch {
	case ctx.Err() != nil:
		return outcome{decision: "interrupted", reason: stoppedWhileRunning, output: output.text()}
	case run.state == nil:
		return outcome{decision: "refused", reason: "cannot start " + shellName, output: run.err.Error()}
	case run.killed:
		return outcome{decision: "interrupted", reason: "timed out", output: output.text()}
	}
	code := exitCode(run.state)
	return outcome{decision: "accepted", output: output.text(), exitCode: &code}
}

// 128 + the signal number when a signal ended the shell, as shells report it.
func exitCode(state *os.ProcessState) int {
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return state.ExitCode()
}

// No lock: os/exec calls Write from one goroutine at a time when Stdout and Stderr are the same writer.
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

func (t *tailBuffer) text() string {
	if t.total <= int64(t.limit) {
		return string(t.buf)
	}
	return fmt.Sprintf("[device-access: output cut to its last %d of %d bytes]\n", len(t.buf), t.total) + string(t.buf)
}
