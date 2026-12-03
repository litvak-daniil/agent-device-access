//go:build unix

package node

import (
	"context"
	"io"
	"os/exec"
	"sync/atomic"
	"syscall"
)

const shellName = "/bin/sh"

// Its own process group, so that a timeout or a stop kills everything the shell started.
func runShell(ctx context.Context, line string, output io.Writer) shellRun {
	cmd := exec.CommandContext(ctx, shellName, "-c", line)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var killed atomic.Bool
	cmd.Cancel = func() error {
		killed.Store(true)
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = execPipeWait
	cmd.Stdout, cmd.Stderr = output, output
	err := cmd.Run()
	return shellRun{state: cmd.ProcessState, err: err, killed: killed.Load()}
}
