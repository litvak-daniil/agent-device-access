//go:build darwin

package node

import "syscall"

// platformFacts on macOS, where the node runs only for the contract suite: kernel and arch from sysctl; macOS has no
// /proc, so uptime, load and memory stay null.
func platformFacts() systemInfo {
	var info systemInfo
	if arch, err := syscall.Sysctl("hw.machine"); err == nil {
		info.Arch = &arch
	}
	if kernel, err := syscall.Sysctl("kern.osrelease"); err == nil {
		info.Kernel = &kernel
	}
	return info
}
