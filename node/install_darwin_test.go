//go:build darwin

package node

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestTheLaunchdJobRunsTheInstalledNode: the plist is one plutil takes, a daemon of the system domain with no user
// named (root), started at load and kept alive, running `run --env-file` on node.env with its log in logFile.
func TestTheLaunchdJobRunsTheInstalledNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), serviceName+".plist")
	if err := os.WriteFile(path, []byte(plistText), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("plutil", "-lint", path).CombinedOutput(); err != nil {
		t.Fatalf("plutil -lint: %v %s", err, out)
	}
	out, err := exec.Command("plutil", "-convert", "json", "-o", "-", path).Output()
	if err != nil {
		t.Fatal(err)
	}
	var job struct {
		Label                string
		ProgramArguments     []string
		EnvironmentVariables map[string]string
		RunAtLoad, KeepAlive bool
		StandardOutPath      string
		StandardErrorPath    string
		UserName             *string
	}
	if err := json.Unmarshal(out, &job); err != nil {
		t.Fatal(err)
	}
	args := []string{"/usr/local/bin/device-access", "run", "--env-file", "/etc/device-access/node.env"}
	if job.Label != "device-access-node" || !slices.Equal(job.ProgramArguments, args) || !job.RunAtLoad || !job.KeepAlive || job.UserName != nil {
		t.Fatalf("the job %+v", job)
	}
	if job.StandardOutPath != logFile || job.StandardErrorPath != logFile || !strings.HasPrefix(job.EnvironmentVariables["PATH"], "/usr/local/bin:") {
		t.Fatalf("the job's log and PATH %+v", job)
	}
	if plistFile != "/Library/LaunchDaemons/device-access-node.plist" {
		t.Fatalf("the plist goes to %s, not where launchd reads the system's daemons", plistFile)
	}
}

// TestTheMacOSPaths: the binary and the config as on Linux, the state in /var/db; node.env names that state.
func TestTheMacOSPaths(t *testing.T) {
	if installed.binary != "/usr/local/bin/device-access" || installed.configDir != "/etc/device-access" ||
		installed.envFile != "/etc/device-access/node.env" || installed.stateDir != "/var/db/device-access" || installed.earlier != "" {
		t.Fatalf("installed %+v", installed)
	}
	if !strings.Contains(envText(testInvite()), "\nNODE_STATE_DIR=/var/db/device-access\n") {
		t.Fatalf("node.env %q", envText(testInvite()))
	}
	purged := []string{"/var/db/device-access", "/var/log/device-access.log", "/var/db/device-access.prev", "/var/db/device-access.swap", "/var/db/device-access.upgrade"}
	if !slices.Equal(installed.purged, purged) {
		t.Fatalf("--purge removes %v", installed.purged)
	}
	owned := []string{"/usr/local/bin/device-access", "/Library/LaunchDaemons/device-access-node.plist", "/etc/device-access", "/var/db/device-access"}
	if !slices.Equal(installed.owned, owned) {
		t.Fatalf("an upgrade snapshots %v", installed.owned)
	}
}

// TestInstallSaysToPutSudoInFront: join, check and uninstall need root; as root, nothing stops them here.
func TestInstallSaysToPutSudoInFront(t *testing.T) {
	err := requireAdmin()
	if os.Geteuid() == 0 {
		if err != nil {
			t.Fatalf("as root: %v", err)
		}
		return
	}
	if err == nil || err.Error() != "install must run as root: put sudo in front" {
		t.Fatalf("error %v", err)
	}
}

// TestLaunchctlPrintIsRead: the state and pid of the job's top level, not of a nested block.
func TestLaunchctlPrintIsRead(t *testing.T) {
	printed := "system/device-access-node = {\n\tactive count = 1\n\tstate = running\n\n\tendpoints = {\n\t\tstate = active\n\t}\n\tpid = 4242\n}\n"
	if m := launchdState.FindStringSubmatch(printed); m == nil || m[1] != "running" {
		t.Fatalf("state %q", m)
	}
	if m := launchdPID.FindStringSubmatch(printed); m == nil || m[1] != "4242" {
		t.Fatalf("pid %q", m)
	}
	if m := launchdState.FindStringSubmatch("x = {\n\tendpoints = {\n\t\tstate = active\n\t}\n}\n"); m != nil {
		t.Fatalf("a nested state was read: %q", m)
	}
}
