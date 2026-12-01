//go:build unix

package cli

import (
	"errors"
	"os"
	"syscall"
)

// lockFile takes the exclusive flock(2) on the open file and waits for it. The lock is the open file's: another open
// of the same file, in this process too, waits. unlockFile, the file's close or the process's end lets it go.
func lockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX)
}

// tryLockFile takes the exclusive flock(2) on the open file when nothing holds it; false when another open file does.
func tryLockFile(file *os.File) (bool, error) {
	err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
		return false, nil
	}
	return err == nil, err
}

func unlockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}
