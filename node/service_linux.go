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

func startService() error {
	if err := atomicfile.Write(unitFile, []byte(unitText), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", unitFile, err)
	}
	return restartService()
}

// restartService (re)starts the service from the unit file as it is now: the one startService wrote, or the one a
// restore put back.
func restartService() error {
	for _, args := range [][]string{{"daemon-reload"}, {"enable", serviceName}, {"restart", serviceName}} {
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	return nil
}

// stopService stops the node; systemd ends every process of its unit, which is why an upgrade started through exec
// runs in a unit of its own (detachUpgrade).
func stopService() error { return systemctl("stop", serviceName) }

// serviceInstalled: a unit file that cannot be examined counts as installed, so that the step that needs it fails
// with the reason.
func serviceInstalled() bool {
	found, err := present(unitFile)
	return found || err != nil
}

// upgradeUnit is the transient unit a detached upgrade runs in. Its fixed name makes a second detached upgrade fail
// loud while one runs: systemd-run refuses a unit name that is loaded.
const upgradeUnit = "device-access-upgrade"

// detachUpgrade starts the program in a transient systemd unit of its own, outside the node's unit and its cgroup,
// so that it survives the stop of the node's service; its output goes to the journal (journalctl -u
// device-access-upgrade), and --collect unloads the unit when it ends, failed or not.
func detachUpgrade(program string, args []string, _ string) (string, error) {
	cmd := exec.Command("systemd-run", append([]string{"--unit=" + upgradeUnit, "--collect", "--quiet",
		"--description=device-access upgrade", "--", program}, args...)...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("systemd-run --unit=%s (is an upgrade running? systemctl status %s): %w", upgradeUnit, upgradeUnit, err)
	}
	return "the systemd unit " + upgradeUnit, nil
}

// nodeLogTail is the end of the node's log, for the upgrade's log before a restore.
func nodeLogTail() string {
	out, err := exec.Command("journalctl", "-u", serviceName, "-n", "40", "--no-pager").CombinedOutput()
	if err != nil {
		return fmt.Sprintf("journalctl -u %s: %v\n%s", serviceName, err, out)
	}
	return string(out)
}

func serviceState() (running bool, line string) {
	state, err := exec.Command("systemctl", "is-active", serviceName).Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) { // is-active exits 3 for a unit that is not active, and still prints its state
		return false, fmt.Sprintf("service %s: cannot ask systemd: %v", serviceName, err)
	}
	text := strings.TrimSpace(string(state))
	return text == "active", fmt.Sprintf("service %s is %s", serviceName, text)
}

func removeService() ([]string, error) {
	if found, err := present(unitFile); err != nil || !found {
		return nil, err
	}
	if err := systemctl("disable", "--now", serviceName); err != nil {
		return nil, err
	}
	if err := os.Remove(unitFile); err != nil {
		return nil, err
	}
	return []string{unitFile}, systemctl("daemon-reload")
}

func systemctl(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}
