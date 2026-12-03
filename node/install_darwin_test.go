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

func TestTheLaunchdJobRunsTheInstalledNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), serviceName+".plist")
	if err := os.WriteFile(path, []byte(plistText("/var/db/device-access")), 0o644); err != nil {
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
	args := []string{"/Library/PrivilegedHelperTools/device-access", "run", "--dir", "/var/db/device-access"}
	if job.Label != "device-access-node" || !slices.Equal(job.ProgramArguments, args) || !job.RunAtLoad || !job.KeepAlive || job.UserName != nil {
		t.Fatalf("the job %+v", job)
	}
	if job.StandardOutPath != logFile || job.StandardErrorPath != logFile || job.EnvironmentVariables["PATH"] != "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin" {
		t.Fatalf("the job's log and PATH %+v", job)
	}
	if plistFile != "/Library/LaunchDaemons/device-access-node.plist" {
		t.Fatalf("the plist goes to %s, not where launchd reads the system's daemons", plistFile)
	}
}

func TestTheMacOSPaths(t *testing.T) {
	if installed.binary != "/Library/PrivilegedHelperTools/device-access" || installed.stateDir != "/var/db/device-access" {
		t.Fatalf("installed %+v", installed)
	}
	purged := []string{"/var/db/device-access", "/var/log/device-access.log", "/var/db/device-access.prev", "/var/db/device-access.swap", "/var/db/device-access.upgrade"}
	if !slices.Equal(installed.purged, purged) {
		t.Fatalf("--purge removes %v", installed.purged)
	}
	owned := []string{"/Library/PrivilegedHelperTools/device-access", "/Library/LaunchDaemons/device-access-node.plist", "/var/db/device-access"}
	if !slices.Equal(installed.owned, owned) {
		t.Fatalf("an upgrade snapshots %v", installed.owned)
	}
}

// launchd runs the binary as root: a user who may write it or a directory above it would be root.
func TestTheBinaryMustBeRootsAlone(t *testing.T) {
	if err := requireRootOnly("/usr/bin/true"); err != nil {
		t.Fatalf("/usr/bin/true: %v", err)
	}
	if err := requireRootOnly("/Library/PrivilegedHelperTools/none/device-access"); err != nil {
		t.Fatalf("a binary and a directory join makes: %v", err)
	}
	mine := filepath.Join(t.TempDir(), "device-access") // $TMPDIR is the user's, under the symlink /var
	if err := requireRootOnly(mine); err == nil || !strings.Contains(err.Error(), "must be root's") {
		t.Fatalf("%s: %v", mine, err)
	}
}

func TestInstallSaysToPutSudoInFront(t *testing.T) {
	err := requireAdmin()
	if os.Geteuid() == 0 {
		if err != nil {
			t.Fatalf("as root: %v", err)
		}
		return
	}
	if err == nil || err.Error() != "this must run as root: put sudo in front" {
		t.Fatalf("error %v", err)
	}
}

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
