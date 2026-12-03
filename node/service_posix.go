//go:build darwin || linux

package node

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

func runService(ctx context.Context, _ string, node func(context.Context)) { node(ctx) }

// Atomic, and the running process goes on from its own inode until the restart.
func replaceBinary(staged, target string) error { return os.Rename(staged, target) }

// Only a missing file is "no"; any other stat error is the caller's to report.
func present(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// The Chmod is needed: MkdirAll leaves the mode of a directory that exists.
func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}
