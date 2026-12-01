//go:build darwin

package node

import (
	"strings"
	"testing"
)

func TestInstallRefusesOutsideLinuxWithSystemd(t *testing.T) {
	if err := requireRootOnSystemd(); err == nil || !strings.Contains(err.Error(), "needs Linux with systemd; this is darwin") {
		t.Fatalf("error %v", err)
	}
}
