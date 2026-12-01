//go:build windows

package node

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// TestTheWindowsPaths: the binary under %ProgramFiles%, node.env, the log and the state in one directory under
// %ProgramData%; uninstall keeps the state and the log, --purge removes the directory.
func TestTheWindowsPaths(t *testing.T) {
	paths := windowsPaths(`C:\ProgramData`, `C:\Program Files`)
	if paths.binary != `C:\Program Files\device-access\device-access.exe` || paths.configDir != `C:\ProgramData\device-access` ||
		paths.envFile != `C:\ProgramData\device-access\node.env` || paths.stateDir != `C:\ProgramData\device-access` || paths.earlier != "" {
		t.Fatalf("paths %+v", paths)
	}
	removed := strings.Join(paths.removed, "|")
	if removed != `C:\Program Files\device-access|C:\ProgramData\device-access\node.env|C:\ProgramData\device-access\node.env.tmp` ||
		strings.Join(paths.purged, "|") != `C:\ProgramData\device-access|C:\ProgramData\device-access.prev|C:\ProgramData\device-access.swap|C:\ProgramData\device-access.upgrade` {
		t.Fatalf("uninstall removes %v, --purge %v", paths.removed, paths.purged)
	}
	if owned := strings.Join(paths.owned, "|"); owned != `C:\Program Files\device-access\device-access.exe|C:\ProgramData\device-access` {
		t.Fatalf("an upgrade snapshots %v", paths.owned)
	}
	if want := windowsPaths(os.Getenv("ProgramData"), os.Getenv("ProgramFiles")); installed.binary != want.binary || logFile != want.stateDir+`\node.log` {
		t.Fatalf("installed %+v, log %s", installed, logFile)
	}
}

// TestTheServiceRunsTheInstalledNode: the service manager starts the installed binary with `run --env-file`, quoted
// as mgr.CreateService quotes it (the path has a space).
func TestTheServiceRunsTheInstalledNode(t *testing.T) {
	want := `"` + installed.binary + `" run --env-file ` + installed.envFile
	if strings.Contains(installed.envFile, " ") {
		want = `"` + installed.binary + `" run --env-file "` + installed.envFile + `"`
	}
	if got := serviceCommandLine(); got != want {
		t.Fatalf("the command line %s, want %s", got, want)
	}
	for _, state := range []svc.State{svc.Stopped, svc.StartPending, svc.StopPending, svc.Running, svc.ContinuePending, svc.PausePending, svc.Paused} {
		if stateNames[state] == "" {
			t.Errorf("no name for the service state %d", state)
		}
	}
}

// TestThePrivateDirectoryIsForSystemAndAdministratorsOnly: the DACL privateDir sets is protected from inheritance and
// grants SYSTEM and the Administrators alone, to everything made inside.
func TestThePrivateDirectoryIsForSystemAndAdministratorsOnly(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(privateDirSDDL)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("the DACL is not protected: %v %v", control, err)
	}
	if got := sd.String(); got != "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" {
		t.Fatalf("the descriptor reads back as %s", got)
	}
}

// TestInstallSaysToRunAsAdministrator: join, check and uninstall need an elevated token.
func TestInstallSaysToRunAsAdministrator(t *testing.T) {
	err := requireAdmin()
	if windows.GetCurrentProcessToken().IsElevated() {
		if err != nil {
			t.Fatalf("elevated: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), "install must run as Administrator") {
		t.Fatalf("error %v", err)
	}
}
