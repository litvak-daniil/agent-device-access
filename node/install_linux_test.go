//go:build linux

package node

import (
	"strings"
	"testing"
)

func TestTheSystemdUnitRunsTheInstalledNode(t *testing.T) {
	want := `[Unit]
Description=agent-device-access node: the agent's hand on this device
StartLimitIntervalSec=0

[Service]
EnvironmentFile=/etc/device-access/node.env
ExecStart=/usr/local/bin/device-access run
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
`
	if unitText != want || unitFile != "/etc/systemd/system/device-access-node.service" {
		t.Fatalf("the unit %s:\n%s", unitFile, unitText)
	}
}

func TestTheLinuxPaths(t *testing.T) {
	if installed.binary != "/usr/local/bin/device-access" || installed.configDir != "/etc/device-access" ||
		installed.envFile != "/etc/device-access/node.env" || installed.stateDir != "/var/lib/device-access" ||
		installed.earlier != "/usr/local/bin/device-access-node" {
		t.Fatalf("installed %+v", installed)
	}
	if !strings.Contains(envText(testInvite()), "\nNODE_STATE_DIR=/var/lib/device-access\n") {
		t.Fatalf("node.env %q", envText(testInvite()))
	}
}

func TestAnUpgradeSnapshotsBothLinuxLayouts(t *testing.T) {
	want := "/usr/local/bin/device-access|/usr/local/bin/device-access-node|/etc/systemd/system/device-access-node.service|/etc/device-access|/var/lib/device-access"
	if owned := strings.Join(installed.owned, "|"); owned != want {
		t.Fatalf("an upgrade snapshots %s", owned)
	}
	purged := "/var/lib/device-access|/var/lib/device-access.prev|/var/lib/device-access.swap|/var/lib/device-access.upgrade"
	if got := strings.Join(installed.purged, "|"); got != purged {
		t.Fatalf("--purge removes %s", got)
	}
}
