//go:build linux

package node

import (
	"strings"
	"testing"
)

func TestTheSystemdUnitRunsTheInstalledNodeOnItsDirectory(t *testing.T) {
	want := `[Unit]
Description=agent-device-access node: the agent's hand on this device
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/device-access run --dir /var/lib/device-access
Restart=always
RestartSec=1
KillMode=mixed

[Install]
WantedBy=multi-user.target
`
	if got := unitText("/var/lib/device-access"); got != want || unitFile != "/etc/systemd/system/device-access-node.service" {
		t.Fatalf("the unit %s:\n%s", unitFile, got)
	}
}

func TestTheLinuxPaths(t *testing.T) {
	if installed.binary != "/usr/local/bin/device-access" || installed.stateDir != "/var/lib/device-access" {
		t.Fatalf("installed %+v", installed)
	}
	purged := "/var/lib/device-access|/var/lib/device-access.upgrade|/var/lib/device-access.prev|/var/lib/device-access.swap"
	if got := strings.Join(installed.purged, "|"); got != purged {
		t.Fatalf("--purge removes %s", got)
	}
}
