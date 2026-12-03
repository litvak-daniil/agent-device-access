package node

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
)

const (
	logTail       = "tail -n 50 " + logFile
	logFollow     = "tail -f " + logFile
	launchdTarget = "system/" + serviceName
	unloadWait    = 10 * time.Second
)

// PATH has /usr/local/bin, which launchd's default lacks, after the system's directories: a root command finds the
// system's tools first. dir holds no character XML would read as markup: join checks it.
func plistText(dir string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + serviceName + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + installedBinary + `</string>
		<string>run</string>
		<string>--dir</string>
		<string>` + dir + `</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin</string>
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
}

// Root: the node key and the login are root's alone, and a job in the system domain starts at boot with nobody logged
// in.
func requireAdmin() error {
	if os.Geteuid() != 0 {
		return errors.New("this must run as root: put sudo in front")
	}
	return nil
}

func requireServiceManager() error { return nil }

// requireRootOnly fails unless path and every directory above it that exists are root's and writable by root alone:
// launchd runs the binary as root, and Homebrew on Intel made /usr/local/bin a user's.
func requireRootOnly(path string) error {
	for ; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		switch {
		case errors.Is(err, os.ErrNotExist): // join makes it, as root
		case err != nil:
			return err
		case info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode()&(os.ModeSymlink|0o022) != 0:
			return fmt.Errorf("%s must be root's, not a link, and not writable by group or others (it is %v, owner uid %d): "+
				"another user could swap the binary the service runs as root", path, info.Mode(), info.Sys().(*syscall.Stat_t).Uid)
		}
		if path == "/" {
			return nil
		}
	}
}

// bootout first, so that launchd reads the new plist; enable undoes a disable, which would make bootstrap fail.
func startService(dir string) error {
	if err := atomicfile.Write(plistFile, []byte(plistText(dir)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", plistFile, err)
	}
	return restartService()
}

func restartService() error {
	if err := unload(); err != nil {
		return err
	}
	if err := launchctl("enable", launchdTarget); err != nil {
		return err
	}
	return launchctl("bootstrap", "system", plistFile)
}

// launchd kills what is left in the job's process group, which is why an upgrade runs in a session of its own.
func stopService() error { return unload() }

// A plist that cannot be examined counts as installed, so that the step that needs it fails with the reason.
func serviceInstalled() bool {
	found, err := present(plistFile)
	return found || err != nil
}

// A new session is a process group launchd does not kill when it stops the node's job; stderr catches a panic.
func detachUpgrade(program string, args []string, logPath string) (string, error) {
	return startInBackground(program, args, logPath, &syscall.SysProcAttr{Setsid: true})
}

func nodeLogTail() string { return fileTail(logFile, 40) }

var (
	launchdState = regexp.MustCompile(`(?m)^\tstate = (\S+)$`)
	launchdPID   = regexp.MustCompile(`(?m)^\tpid = (\d+)$`)
)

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

// A bootstrap right after a bootout can fail while the old job is still being torn down.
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

func launchctl(args ...string) error {
	cmd := exec.Command("launchctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("launchctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}
