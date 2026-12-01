//go:build unix

package node

import (
	"context"
	"io"
	"os/exec"
	"sync/atomic"
	"syscall"
)

// shellName is the shell exec runs, as the refusal "cannot start /bin/sh" names it.
const shellName = "/bin/sh"

// runShell runs `/bin/sh -c line` in its own process group, in "/", with stdin from /dev/null. When ctx is done the
// whole group is killed with SIGKILL.
func runShell(ctx context.Context, line string, output io.Writer) shellRun {
	cmd := exec.CommandContext(ctx, shellName, "-c", line)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var timedOut atomic.Bool
	cmd.Cancel = func() error {
		timedOut.Store(true)
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = execPipeWait
	cmd.Stdout, cmd.Stderr = output, output
	// A non-zero exit and a pipe held past execPipeWait are errors of Run, yet both leave ProcessState set: only a
	// shell that did not start leaves it nil.
	err := cmd.Run()
	return shellRun{state: cmd.ProcessState, err: err, timedOut: timedOut.Load()}
}
