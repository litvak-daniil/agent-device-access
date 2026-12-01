//go:build windows

package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// shellName is the shell exec runs, as the refusal "cannot start cmd.exe" names it.
const shellName = "cmd.exe"

// runShell runs `cmd.exe /S /C "line"` from the system directory, in a job object of its own, in the root of the
// system drive (C:\), with stdin from NUL. With /S cmd.exe strips only the first and the last quote of what follows
// /C (`cmd /?`, how quotes after /C are read), so it runs line exactly as the order wrote it. The shell starts
// suspended and runs only once it is in the job, so every process it starts is in the job too; when ctx is done the
// job is terminated, which ends the whole tree. A process still running when cmd.exe exits stays, as a background
// child does on Unix: closing the job's handle does not end it.
func runShell(ctx context.Context, line string, output io.Writer) shellRun {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return shellRun{err: fmt.Errorf("the system directory: %w", err)}
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return shellRun{err: fmt.Errorf("a job object: %w", err)}
	}
	defer windows.CloseHandle(job)
	cmd := exec.CommandContext(ctx, filepath.Join(system, shellName))
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: shellName + ` /S /C "` + line + `"`, CreationFlags: windows.CREATE_SUSPENDED}
	cmd.Dir = driveRoot(system)
	var timedOut atomic.Bool
	cmd.Cancel = func() error {
		timedOut.Store(true)
		return windows.TerminateJobObject(job, 1)
	}
	cmd.WaitDelay = execPipeWait
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		return shellRun{err: err}
	}
	if err := runInJob(job, cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill() // still suspended: it has started nothing
		_ = cmd.Wait()
		return shellRun{err: err}
	}
	// As on Unix, a non-zero exit and a pipe held past execPipeWait are errors of Wait, yet both leave ProcessState set.
	err = cmd.Wait()
	return shellRun{state: cmd.ProcessState, err: err, timedOut: timedOut.Load()}
}

// driveRoot is the root of the drive that holds the directory: C:\ for C:\Windows\System32.
func driveRoot(directory string) string { return filepath.VolumeName(directory) + `\` }

// runInJob puts the suspended process in the job, then resumes its thread: from then on every process it starts is
// in the job too.
func runInJob(job windows.Handle, pid int) error {
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(process)
	if err := windows.AssignProcessToJobObject(job, process); err != nil {
		return fmt.Errorf("put process %d in a job object: %w", pid, err)
	}
	return resumeThreads(uint32(pid))
}

// resumeThreads resumes the threads of a process that CreateProcess made suspended (one thread). os/exec does not
// keep the thread's handle, so the thread is found in a snapshot of the system's threads.
func resumeThreads(pid uint32) error {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return fmt.Errorf("a snapshot of the threads: %w", err)
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	resumed := 0
	var walked error
	for walked = windows.Thread32First(snapshot, &entry); walked == nil; walked = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID != pid {
			continue
		}
		if err := resumeThread(entry.ThreadID); err != nil {
			return fmt.Errorf("resume thread %d of process %d: %w", entry.ThreadID, pid, err)
		}
		resumed++
	}
	if !errors.Is(walked, windows.ERROR_NO_MORE_FILES) {
		return fmt.Errorf("the threads of process %d: %w", pid, walked)
	}
	if resumed == 0 {
		return fmt.Errorf("process %d has no thread to resume", pid)
	}
	return nil
}

func resumeThread(id uint32) error {
	thread, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, id)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(thread)
	_, err = windows.ResumeThread(thread)
	return err
}
