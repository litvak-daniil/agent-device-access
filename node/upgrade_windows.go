//go:build windows

package node

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// allBytes locks the whole lock file, which is never read or written (as cli/filelock_windows.go does).
const allBytes = ^uint32(0)

// tryLock takes the exclusive LockFileEx lock on the open file when nothing holds it; false when another handle does.
// The handle's close or the process's end lets it go.
func tryLock(file *os.File) (bool, error) {
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
	err := windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, allBytes, allBytes, new(windows.Overlapped))
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}

func unlock(file *os.File) error {
	return windows.UnlockFileEx(windows.Handle(file.Fd()), 0, allBytes, allBytes, new(windows.Overlapped))
}

// freeBytes is the space the volume that holds the directory has for this user.
func freeBytes(dir string) (int64, error) {
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var available, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(path, &available, &total, &free); err != nil {
		return 0, err
	}
	return int64(available), nil
}
