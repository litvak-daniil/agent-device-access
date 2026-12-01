//go:build !linux

package node

// launchd kills only the job's process group, the Windows service manager only the service's process.
func refuseInsideService() error { return nil }
