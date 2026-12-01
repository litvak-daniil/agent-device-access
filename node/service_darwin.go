package node

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
)

// The node as a launchd daemon in the system domain: root, started at boot with nobody logged in, started again
// whenever it exits (launchd waits at least 10 s between two starts), stdout and stderr appended to logFile.
// install.go says what each function here does for join, check and uninstall.

const (
	logTail   = "tail -n 50 " + logFile
	logFollow = "tail -f " + logFile
	// launchdTarget names the job in launchctl's commands.
	launchdTarget = "system/" + serviceName
	// unloadWait bounds the wait for launchd to let go of the job after bootout.
	unloadWait = 10 * time.Second
)

// plistText is the job's property list. RunAtLoad starts it at bootstrap and at boot, KeepAlive again after every
// exit. PATH is the one of macOS's /etc/paths, so that exec finds what a login shell finds in /usr/local/bin; launchd's
// own default lacks it.
const plistText = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + serviceName + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + installedBinary + `</string>
		<string>run</string>
		<string>--env-file</string>
		<string>` + envFile + `</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>` + logFile + `</string>
	<key>StandardErrorPath</key>
	<string>` + logFile + `</string>
</dict>
</plist>
`

// requireAdmin: the job goes into the system domain, so that the node starts at boot with nobody logged in.
func requireAdmin() error {
	if os.Geteuid() != 0 {
		return errors.New("install must run as root: put sudo in front")
	}
	return nil
}

// beforeBinaryCopy has nothing to do: the copy is renamed over the binary the job runs, and the restart runs the new
// one.
func beforeBinaryCopy() error { return nil }

// startService writes the plist and loads it again: bootout of the job loaded before, so that launchd reads the new
// plist, then bootstrap, which starts it. enable undoes a disable (launchctl disable, or Login Items in System
// Settings), which would make bootstrap fail.
func startService() error {
	if err := atomicfile.Write(plistFile, []byte(plistText), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", plistFile, err)
	}
	return restartService()
}

// restartService loads the plist as it is now (the one startService wrote, or the one a restore put back) and starts
// the job.
func restartService() error {
	if err := unload(); err != nil {
		return err
	}
	if err := launchctl("enable", launchdTarget); err != nil {
		return err
	}
	return launchctl("bootstrap", "system", plistFile)
}

// stopService boots the job out. launchd then kills what is left in the job's process group (launchd.plist(5),
// AbandonProcessGroup), which is why an upgrade started through exec runs in a session of its own (detachUpgrade).
func stopService() error { return unload() }

func serviceInstalled() bool {
	_, err := os.Stat(plistFile)
	return err == nil
}

// detachUpgrade starts the program in a new session (setsid), so in a process group of its own, which launchd does
// not kill when it stops the node's job; stdin and stdout are /dev/null, stderr is appended to the upgrade's log, so
// that a panic lands there. It returns at once; the program goes on after this process ends.
func detachUpgrade(program string, args []string, logPath string) (string, error) {
	return startInBackground(program, args, logPath, &syscall.SysProcAttr{Setsid: true})
}

// nodeLogTail is the end of the node's log, for the upgrade's log before a restore.
func nodeLogTail() string { return fileTail(logFile, 40) }

var (
	launchdState = regexp.MustCompile(`(?m)^\tstate = (\S+)$`)
	launchdPID   = regexp.MustCompile(`(?m)^\tpid = (\d+)$`)
)

// serviceState reads `launchctl print`, whose top level says the job's state and, while it runs, its pid.
func serviceState() (running bool, line string) {
	out, err := exec.Command("launchctl", "print", launchdTarget).Output()
	if err != nil {
		return false, fmt.Sprintf("service %s is not loaded in launchd (launchctl print %s: %v)", serviceName, launchdTarget, err)
	}
	state := "in an unknown state"
	if m := launchdState.FindSubmatch(out); m != nil {
		state = string(m[1])
	}
	line = fmt.Sprintf("service %s is %s", serviceName, state)
	if m := launchdPID.FindSubmatch(out); m != nil {
		line += ", pid " + string(m[1])
	}
	return state == "running", line
}

func removeService() ([]string, error) {
	if err := unload(); err != nil {
		return nil, err
	}
	if err := os.Remove(plistFile); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return []string{plistFile}, nil
}

// unload boots the job out when launchd holds it, and waits until launchd has let go of it: a bootstrap right after a
// bootout can fail while the old job is still being torn down.
func unload() error {
	if !loaded() {
		return nil
	}
	if err := launchctl("bootout", launchdTarget); err != nil {
		return err
	}
	for deadline := time.Now().Add(unloadWait); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if !loaded() {
			return nil
		}
	}
	return fmt.Errorf("launchd still holds %s %v after launchctl bootout", launchdTarget, unloadWait)
}

func loaded() bool { return exec.Command("launchctl", "print", launchdTarget).Run() == nil }

// runService runs the node: launchd starts it as any program.
func runService(node func()) { node() }

func privateDir(dir string) error { return os.MkdirAll(dir, 0o700) }

func launchctl(args ...string) error {
	cmd := exec.Command("launchctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("launchctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}
