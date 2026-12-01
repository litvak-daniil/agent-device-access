//go:build darwin || linux

package node

import (
	"errors"
	"io/fs"
	"os"
)

// runService runs the node: systemd and launchd start it as any program.
func runService(node func()) { node() }

// replaceBinary renames the staged copy over the installed binary: atomic, and the process that runs the old one goes
// on from its own inode until the restart.
func replaceBinary(staged, target string) error { return os.Rename(staged, target) }

// present says whether the service's definition file is there: only a missing file is "no", any other error from
// stat (a permission, a loop in a link) is the caller's to report, not a service that is not installed.
func present(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// privateDir makes dir, and its parents, and sets dir to 0700 whether it was there before or not: MkdirAll leaves
// the mode of a directory that exists (CONTRACT.md, "State on disk": only root opens it).
func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}
