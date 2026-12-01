//go:build linux || darwin

package node

import "syscall"

// rootFreeMB is the space on "/" available to unprivileged users (what df shows as Avail), in MiB.
func rootFreeMB() *int64 {
	var stat syscall.Statfs_t
	if syscall.Statfs("/", &stat) != nil {
		return nil
	}
	free := int64(stat.Bavail) * int64(stat.Bsize) / mib
	return &free
}
