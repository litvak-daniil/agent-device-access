//go:build !linux

package node

// refuseInsideService has nothing to refuse outside Linux: launchd kills only the process group of the node's job,
// and exec runs each order in a group of its own (exec_unix.go); the Windows service manager ends only the service's
// own process, and the job object of exec ends its processes only at a timeout (docs/reference.md, "Updating and
// rolling back"). A foreground supervisor started through exec survives the stop of the service there.
func refuseInsideService() error { return nil }
