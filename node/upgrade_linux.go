//go:build linux

package node

import (
	"fmt"
	"os"
)

// refuseInsideService: a supervisor that runs in the node's own systemd unit (an upgrade started through exec
// without --detach) is stopped with the unit, since systemd ends every process of its cgroup, and leaves the install
// half done. /proc/self/cgroup names the unit; --detach starts the supervisor in a unit of its own.
func refuseInsideService() error {
	cgroup, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return fmt.Errorf("cannot tell whether this runs inside the node's service: %w", err)
	}
	if inUnit(string(cgroup), serviceName) {
		return fmt.Errorf("this runs inside the node's service %s, which the upgrade stops, and systemd would end it with the service: run it with --detach", serviceName)
	}
	return nil
}
