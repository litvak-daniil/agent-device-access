// Package atomicfile replaces a file so that a crash or a power loss leaves the old content or the new one.
package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
)

// Write gives the file exactly mode, whatever the umask; on Windows only the read-only bit means anything.
func Write(path string, data []byte, mode os.FileMode) error {
	// A temp file per call: two writers of one path must not share an inode.
	file, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := file.Name()
	if err := writeAndSync(file, data, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return SyncDir(filepath.Dir(path))
}

// writeAndSync: (*os.File).Sync is F_FULLFSYNC on macOS, where a plain fsync leaves the data in the drive's cache.
func writeAndSync(file *os.File, data []byte, mode os.FileMode) error {
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// SyncDir fsyncs a directory: a file's fsync does not cover its directory entry. On Windows it does nothing: Go
// opens a directory there read-only, and FlushFileBuffers needs write access.
func SyncDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
