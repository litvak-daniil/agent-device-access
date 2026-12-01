//go:build unix

// Package filelock is the exclusive lock on an open file that the CLI (renewal, board) and the node's upgrade take:
// flock(2) on Unix, LockFileEx on Windows. The lock is the open file's: another open of the same file, in this
// process too, waits or fails. Unlock, the file's close or the process's end lets it go.
package filelock

import (
	"errors"
	"os"
	"syscall"
)

// Lock takes the lock and waits for it.
func Lock(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX)
}

// TryLock takes the lock when nothing holds it; false when another open file does.
func TryLock(file *os.File) (bool, error) {
	err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
		return false, nil
	}
	return err == nil, err
}

func Unlock(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}
