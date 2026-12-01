//go:build windows

package cli

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// allBytes locks the whole file, as Go's own cmd/go does (lockedfile/internal/filelock): the lock file is never read
// or written, so the range only has to be the same for every process.
const allBytes = ^uint32(0)

// lockFile takes the exclusive LockFileEx lock on the open file and waits for it. The lock is the open handle's:
// another open of the same file, in this process too, waits. unlockFile lets it go. Windows also drops it when the
// handle is closed or the process ends, but LockFileEx's documentation says that this may take a while, so the
// callers unlock before they close.
func lockFile(file *os.File) error {
	return windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, allBytes, allBytes, new(windows.Overlapped))
}

// tryLockFile takes the exclusive LockFileEx lock on the open file when nothing holds it; false when another open
// handle does.
func tryLockFile(file *os.File) (bool, error) {
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
	err := windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, allBytes, allBytes, new(windows.Overlapped))
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}

func unlockFile(file *os.File) error {
	return windows.UnlockFileEx(windows.Handle(file.Fd()), 0, allBytes, allBytes, new(windows.Overlapped))
}
