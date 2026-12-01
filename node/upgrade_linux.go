//go:build linux

package node

import (
	"fmt"
	"os"
)

// systemd ends every process of a stopped unit's cgroup, so a supervisor inside the node's unit would end with it.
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
