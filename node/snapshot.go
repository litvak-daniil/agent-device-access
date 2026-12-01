package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
)

// A snapshot is a copy of everything an install owns (installPaths.owned): the binary or binaries, the service's
// definition, node.env and the state directory. It lives in a directory of its own, made as the state directory is
// (privateDir): each path that existed is copied there under a number, and manifest.json says for each path where it
// was, its mode, and whether it existed at all. restoreSnapshot puts every path back as it was and removes the paths
// that did not exist. upgrade.go takes one before it installs a binary, and restores it when the new node is not
// healthy or on a rollback.

const manifestFile = "manifest.json"

// manifest is what a snapshot holds. It is written last, so a directory without it is a snapshot a crash cut, and
// nothing restores it.
type manifest struct {
	Version string         `json:"version"` // the node version that ran from the install, as its board record said
	Taken   string         `json:"taken"`   // RFC 3339, UTC
	Paths   []snapshotPath `json:"paths"`
}

// snapshotPath is one path of the install as it was when the snapshot was taken.
type snapshotPath struct {
	Path   string      `json:"path"`
	Exists bool        `json:"exists"`
	Dir    bool        `json:"dir,omitempty"`
	Mode   fs.FileMode `json:"mode,omitempty"` // the permission bits
	Copy   string      `json:"copy,omitempty"` // the name of its copy in the snapshot directory
}

// takeSnapshot copies the paths into dir, replacing whatever was there, and writes the manifest last. It builds the
// snapshot in <dir>.new and moves it to dir only when it is whole, so that a snapshot that fails (a link in the
// install, a full disk) leaves the one before, the rollback point, as it was. A path must be a regular file or a
// directory of regular files and directories; anything else (a link, a device) fails loud.
func takeSnapshot(dir string, paths []string, version string, now time.Time) error {
	building := dir + ".new"
	if err := os.RemoveAll(building); err != nil {
		return err
	}
	if err := writeSnapshot(building, paths, version, now); err != nil {
		_ = os.RemoveAll(building)
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.Rename(building, dir)
}

// writeSnapshot is takeSnapshot's copy into a directory that does not exist yet.
func writeSnapshot(dir string, paths []string, version string, now time.Time) error {
	if err := privateDir(dir); err != nil {
		return err
	}
	m := manifest{Version: version, Taken: now.UTC().Format(time.RFC3339)}
	for i, path := range paths {
		entry := snapshotPath{Path: path}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			m.Paths = append(m.Paths, entry)
			continue
		}
		if err != nil {
			return err
		}
		entry.Exists, entry.Dir, entry.Mode, entry.Copy = true, info.IsDir(), info.Mode().Perm(), strconv.Itoa(i)
		if err := copyPath(path, filepath.Join(dir, entry.Copy), info); err != nil {
			return fmt.Errorf("copy %s: %w", path, err)
		}
		m.Paths = append(m.Paths, entry)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, manifestFile), append(raw, '\n'), 0o600)
}

// readManifest reads the manifest of the snapshot in dir; an error when there is no whole snapshot there.
func readManifest(dir string) (manifest, error) {
	var m manifest
	raw, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return m, fmt.Errorf("no snapshot in %s: %w", dir, err)
	}
	if err := json.Unmarshal(raw, &m); err != nil || len(m.Paths) == 0 {
		return m, fmt.Errorf("%s does not hold the manifest of a snapshot", filepath.Join(dir, manifestFile))
	}
	return m, nil
}

// restoreSnapshot puts every path of the snapshot in dir back as it was, but the paths of keep, which stay as they
// are: a file or a directory with its content and mode, and a path that did not exist removed. It goes on past a path
// it cannot put back, and returns every such failure: a half-restored install is better than one left at the first
// error.
func restoreSnapshot(dir string, keep ...string) (manifest, error) {
	m, err := readManifest(dir)
	if err != nil {
		return m, err
	}
	var failures []error
	for _, entry := range m.Paths {
		if slices.Contains(keep, entry.Path) {
			continue
		}
		if err := restorePath(dir, entry); err != nil {
			failures = append(failures, fmt.Errorf("put back %s: %w", entry.Path, err))
		}
	}
	return m, errors.Join(failures...)
}

func restorePath(dir string, entry snapshotPath) error {
	switch {
	case !entry.Exists:
		return os.RemoveAll(entry.Path)
	case entry.Dir:
		return restoreDir(filepath.Join(dir, entry.Copy), entry)
	default:
		return copyFile(filepath.Join(dir, entry.Copy), entry.Path, entry.Mode)
	}
}

// restoreDir puts the copy of a directory back at entry.Path. The copy is made beside it in <path>.restore and moved
// in only when whole, the directory that is there moving aside to <path>.replaced meanwhile: nothing is removed
// before the restored directory is in place, so that a failure midway leaves the directory as it was (a node key and
// a node.env that a half-done restore removed would be lost with the device's identity).
func restoreDir(copy string, entry snapshotPath) error {
	building, replaced := entry.Path+".restore", entry.Path+".replaced"
	if err := os.RemoveAll(building); err != nil {
		return err
	}
	if err := privateDir(building); err != nil {
		return err
	}
	if err := copyTree(copy, building); err != nil {
		_ = os.RemoveAll(building)
		return err
	}
	if err := os.Chmod(building, entry.Mode); err != nil {
		_ = os.RemoveAll(building)
		return err
	}
	if err := os.RemoveAll(replaced); err != nil {
		return err
	}
	if err := os.Rename(entry.Path, replaced); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.RemoveAll(building)
		return err
	}
	if err := os.Rename(building, entry.Path); err != nil {
		if backErr := os.Rename(replaced, entry.Path); backErr != nil && !errors.Is(backErr, os.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("and %s could not be moved back: %w", replaced, backErr))
		}
		return err
	}
	return os.RemoveAll(replaced)
}

// copyPath copies a regular file, or a directory of them, to target.
func copyPath(source, target string, info fs.FileInfo) error {
	switch {
	case info.Mode().IsRegular():
		return copyFile(source, target, info.Mode().Perm())
	case info.IsDir():
		if err := privateDir(target); err != nil {
			return err
		}
		return copyTree(source, target)
	default:
		return fmt.Errorf("%s is neither a regular file nor a directory (%v)", source, info.Mode().Type())
	}
}

// copyTree copies what the directory source holds into the directory target, which exists.
func copyTree(source, target string) error {
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return err
		}
		from, to := filepath.Join(source, entry.Name()), filepath.Join(target, entry.Name())
		if info.IsDir() {
			if err := os.Mkdir(to, info.Mode().Perm()); err != nil {
				return err
			}
			if err := copyTree(from, to); err != nil {
				return err
			}
			continue
		}
		if err := copyPath(from, to, info); err != nil {
			return err
		}
	}
	return nil
}

// copyFile writes the content of source to target with the mode, through atomicfile: a crash leaves target as it was
// or whole, never cut.
func copyFile(source, target string, mode fs.FileMode) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return atomicfile.Write(target, data, mode)
}

// pathSize is the bytes a file holds, or the files in a directory; 0 for a path that does not exist.
func pathSize(path string) (int64, error) {
	var size int64
	err := filepath.WalkDir(path, func(_ string, entry fs.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			size += info.Size()
		}
		return nil
	})
	return size, err
}
