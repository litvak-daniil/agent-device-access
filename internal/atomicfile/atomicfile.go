// Package atomicfile replaces a file so that a crash or a power loss leaves the old content or the new one
// (CONTRACT.md, "State on disk"). The device and the CLI write every file they replace through it.
package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
)

// Write writes path+".tmp", fsyncs it, renames it over path and fsyncs the directory (not on Windows, SyncDir): a
// crash leaves the old or the new file, and the rename itself survives a power loss. The file gets exactly mode,
// whatever the umask or the mode of a temp file a crash left; on Windows only its read-only bit means anything. A
// failed write removes the temp file. A running binary can be replaced this way on Unix; the old process keeps its
// open copy.
func Write(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := writeAndSync(tmp, data, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return SyncDir(filepath.Dir(path))
}

// writeAndSync writes the file and fsyncs it: (*os.File).Sync is fsync(2) on Linux, fcntl F_FULLFSYNC on macOS,
// where a plain fsync leaves the data in the drive's cache, and FlushFileBuffers on Windows.
func writeAndSync(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	// The mode of an existing temp file is kept by OpenFile; Chmod makes it the one asked for.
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

// SyncDir fsyncs a directory, so that a file created, renamed or removed in it is still there, or still gone, after a
// power loss: the fsync of a file does not cover its directory entry. Windows has no fsync of a directory: Go opens a
// directory there for reading only, and FlushFileBuffers needs a handle with write access. So on Windows SyncDir does
// nothing; a rename there still leaves the old file or the new one, and whether it survives a power loss that comes
// right after it is up to the file system.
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
