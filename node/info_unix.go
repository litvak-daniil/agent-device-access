//go:build linux || darwin

package node

import "syscall"

// Bavail, not Bfree: the space unprivileged users can use, as df shows it.
func rootFreeMB() *int64 {
	var stat syscall.Statfs_t
	if syscall.Statfs("/", &stat) != nil {
		return nil
	}
	free := int64(stat.Bavail) * int64(stat.Bsize) / mib
	return &free
}
