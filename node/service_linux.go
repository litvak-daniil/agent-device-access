package node

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
)

// The node as a systemd system unit: root, started at boot with nobody logged in, restarted a second after any exit,
// its log in the journal. install.go says what each function here does for join, check and uninstall.

const (
	logTail   = "journalctl -u " + serviceName + " -n 50"
	logFollow = "journalctl -u " + serviceName + " -f"
)

// unitText has no network-online dependency: the node retries the gateways and relays by itself, so it starts at
// boot without waiting for the network. StartLimitIntervalSec=0: by default systemd stops restarting a unit after 5 starts in
// 10 s, and the device would stay unreachable until someone logs in.
const unitText = `[Unit]
Description=agent-device-access node: the agent's hand on this device
StartLimitIntervalSec=0

[Service]
EnvironmentFile=` + envFile + `
ExecStart=` + installedBinary + ` run
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
`

// requireAdmin: the install writes a system unit, so that the node starts at boot with nobody logged in.
func requireAdmin() error {
	if info, err := os.Stat("/run/systemd/system"); err != nil || !info.IsDir() {
		return errors.New("install needs Linux with systemd; systemd is not running here (/run/systemd/system is missing)")
	}
	if os.Geteuid() != 0 {
		return errors.New("install must run as root: put sudo in front")
	}
	return nil
}

// beforeBinaryCopy has nothing to do: the copy is renamed over the binary the unit runs, and the restart runs the new
// one.
func beforeBinaryCopy() error { return nil }

func startService() error {
	if err := atomicfile.Write(unitFile, []byte(unitText), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", unitFile, err)
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", serviceName}, {"restart", serviceName}} {
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	return nil
}

func serviceState() (running bool, line string) {
	state, _ := exec.Command("systemctl", "is-active", serviceName).Output()
	text := strings.TrimSpace(string(state))
	return text == "active", fmt.Sprintf("service %s is %s", serviceName, text)
}

func removeService() ([]string, error) {
	if _, err := os.Stat(unitFile); err != nil {
		return nil, nil
	}
	if err := systemctl("disable", "--now", serviceName); err != nil {
		return nil, err
	}
	if err := os.Remove(unitFile); err != nil {
		return nil, err
	}
	return []string{unitFile}, systemctl("daemon-reload")
}

// runService runs the node: systemd starts it as any program.
func runService(node func()) { node() }

func privateDir(dir string) error { return os.MkdirAll(dir, 0o700) }

func systemctl(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}
