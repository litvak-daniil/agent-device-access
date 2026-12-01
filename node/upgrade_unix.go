//go:build unix

package node

import (
	"errors"
	"os"
	"syscall"
)

// tryLock takes the exclusive flock(2) on the open file when nothing holds it; false when another open file does. The
// file's close or the process's end lets it go, so a supervisor that crashed holds nothing.
func tryLock(file *os.File) (bool, error) {
	err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
		return false, nil
	}
	return err == nil, err
}

func unlock(file *os.File) error { return syscall.Flock(int(file.Fd()), syscall.LOCK_UN) }

// freeBytes is the space the file system that holds the directory has for root.
func freeBytes(dir string) (int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return 0, err
	}
	return int64(stat.Bavail) * int64(stat.Bsize), nil
}
