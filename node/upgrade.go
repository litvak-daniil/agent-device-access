package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/filelock"
)

// Each service_<os>.go also declares restartService, stopService, serviceInstalled, detachUpgrade and nodeLogTail.

const (
	// DefaultUpgradeWait is how long a new or a restored node has to become healthy.
	DefaultUpgradeWait = 2 * time.Minute
	orderWait          = time.Minute
	// The detacher holds the lock until it has written the status.
	upgradeLockWait = 30 * time.Second
	upgradeSpare    = 32 << 20
	versionWait     = 30 * time.Second

	upgradeStatusFile = "status.json"
	upgradeLogFile    = "upgrade.log"
	upgradeLockFile   = "lock"
	supervisorFile    = "supervisor"
)

// Variables so that a test does not wait them out.
var (
	upgradeStable     = 10 * time.Second
	upgradeProbeEvery = 3 * time.Second
)

// A test replaces ops, so that a run works on temporary directories without a service.
type deviceOps struct {
	stop    func() error
	restart func() error
	state   func() (running bool, line string)
	health  func(addr string) (healthReply, error)
	logTail func() string
}

var ops = deviceOps{
	stop: stopService, restart: restartService, state: serviceState, health: readHealth, logTail: nodeLogTail,
}

// The values of UpgradeStatus.Status.
const (
	UpgradeRunning        = "running"
	UpgradeOK             = "ok"          // the new install (for a rollback, the one before) runs and is healthy
	UpgradeRolledBack     = "rolled-back" // it did not take: the install that ran before runs again, healthy
	UpgradeRollbackFailed = "rollback-failed"
)

// UpgradeStatus is status.json, which each run replaces as it goes.
type UpgradeStatus struct {
	Status   string `json:"status"`
	Action   string `json:"action"` // upgrade or rollback
	From     string `json:"from"`   // the version that ran before; "" until read
	To       string `json:"to"`
	Started  string `json:"started"`
	Finished string `json:"finished,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// ErrRolledBack and ErrRollbackFailed end a run whose status says so: exit 1 and exit 2 of `upgrade`.
var (
	ErrRolledBack     = errors.New("rolled back")
	ErrRollbackFailed = errors.New("rollback failed")
)

// DeviceFiles are the paths the CLI's exec orders name; cmd.exe expands %ProgramFiles% and %ProgramData%.
type DeviceFiles struct {
	Binary string
	Status string
	Log    string
}

func DeviceFilesOf(goos string) (DeviceFiles, error) {
	unixFiles := func(binary, stateDir string) DeviceFiles {
		dir := stateDir + ".upgrade/"
		return DeviceFiles{Binary: binary, Status: dir + upgradeStatusFile, Log: dir + upgradeLogFile}
	}
	switch goos {
	case "linux":
		return unixFiles("/usr/local/bin/device-access", "/var/lib/device-access"), nil
	case "darwin":
		return unixFiles("/Library/PrivilegedHelperTools/device-access", "/var/db/device-access"), nil
	case "windows":
		dir := `%ProgramData%\device-access.upgrade\`
		return DeviceFiles{Binary: `%ProgramFiles%\device-access\device-access.exe`, Status: dir + upgradeStatusFile, Log: dir + upgradeLogFile}, nil
	}
	return DeviceFiles{}, fmt.Errorf("no install of device-access is known on %q", goos)
}

func statusPath() string { return filepath.Join(installed.upgradeDir(), upgradeStatusFile) }
func logPath() string    { return filepath.Join(installed.upgradeDir(), upgradeLogFile) }

// The binary that runs a detached upgrade, the one the last upgrade or rollback replaced, and the one an upgrade or
// rollback replaces, until the binary it installs is healthy.
func supervisorPath() string { return upgradeBinary(supervisorFile) }
func previousPath() string   { return upgradeBinary("previous") }
func swapPath() string       { return upgradeBinary("swap") }

func upgradeBinary(name string) string {
	path := filepath.Join(installed.upgradeDir(), name)
	if runtime.GOOS == "windows" {
		path += ".exe" // CreateProcess runs a file without an extension as <name>.exe
	}
	return path
}

// Upgrade checks root, the binary, the install and the free space before anything changes.
func Upgrade(binary string, wait time.Duration, detach bool) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	candidate, err := filepath.Abs(binary)
	if err != nil {
		return err
	}
	version, err := binaryVersion(candidate)
	if err != nil {
		return err
	}
	if err := findInstall(); err != nil {
		return err
	}
	if err := checkSpace(candidate); err != nil {
		return err
	}
	status := UpgradeStatus{Action: "upgrade", To: version}
	if detach {
		return startDetached(status, "upgrade", "--binary", candidate, "--wait", wait.String())
	}
	return supervise(status, func(r *upgradeRun) error { return r.upgrade(candidate, wait) })
}

// Rollback swaps the installed binary with the one the last upgrade or rollback replaced.
func Rollback(wait time.Duration, detach bool) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if err := findInstall(); err != nil {
		return err
	}
	source, err := rollbackSource()
	if err != nil {
		return err
	}
	if !exists(source) {
		return fmt.Errorf("nothing to roll back to: no %s, where an upgrade keeps the binary it replaces", source)
	}
	version, err := binaryVersion(source)
	if err != nil {
		return err
	}
	if err := checkSpace(source); err != nil {
		return err
	}
	status := UpgradeStatus{Action: "rollback", To: version}
	if detach {
		return startDetached(status, "upgrade", "--rollback", "--wait", wait.String())
	}
	return supervise(status, func(r *upgradeRun) error { return r.rollback(source, wait) })
}

// A copy: a rollback replaces the installed binary, which Windows does not allow while it runs. The lock is held
// until the status says "running", so that the CLI never reads the status of an earlier run.
func startDetached(status UpgradeStatus, args ...string) error {
	dir := installed.upgradeDir()
	if err := privateDir(dir); err != nil {
		return err
	}
	release, err := lockUpgrade(dir, 0)
	if err != nil {
		return err
	}
	defer release()
	self, err := os.Executable()
	if err != nil {
		return err
	}
	supervisor := supervisorPath()
	if !strings.EqualFold(filepath.Clean(self), supervisor) {
		if err := copyFile(self, supervisor, 0o700); err != nil {
			return fmt.Errorf("copy this binary to %s: %w", supervisor, err)
		}
	}
	where, err := detachUpgrade(supervisor, args, logPath())
	if err != nil {
		return err
	}
	status.Status, status.Started = UpgradeRunning, nowText()
	if err := writeStatus(status); err != nil {
		return err
	}
	fmt.Printf("%s to %s started outside the node's service (%s); status: %s; log: %s\n", status.Action, status.To, where, statusPath(), logPath())
	return nil
}

func startInBackground(program string, args []string, log string, attributes *syscall.SysProcAttr) (string, error) {
	file, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer file.Close()
	cmd := exec.Command(program, args...)
	cmd.Stderr = file
	cmd.SysProcAttr = attributes
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start %s: %w", program, err)
	}
	where := fmt.Sprintf("process %d", cmd.Process.Pid)
	return where, cmd.Process.Release()
}

func supervise(status UpgradeStatus, work func(r *upgradeRun) error) error {
	if err := refuseReplacingSelf(); err != nil {
		return err
	}
	if err := refuseInsideService(); err != nil {
		return err
	}
	dir := installed.upgradeDir()
	if err := privateDir(dir); err != nil {
		return err
	}
	release, err := lockUpgrade(dir, upgradeLockWait)
	if err != nil {
		return err
	}
	defer release()
	log, err := os.OpenFile(logPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	r := &upgradeRun{log: log, status: status}
	r.status.Status, r.status.Started = UpgradeRunning, nowText()
	r.say("%s to %s by %s %s (pid %d)", status.Action, status.To, os.Args[0], Version, os.Getpid())
	if err := writeStatus(r.status); err != nil {
		return err
	}
	return work(r)
}

// Windows does not let a running .exe be replaced, so a supervisor must not run from the installed binary.
func refuseReplacingSelf() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if runtime.GOOS == "windows" && strings.EqualFold(installed.binary, self) {
		return fmt.Errorf("Windows cannot replace %s while it runs: run the upgrade with --detach, which runs a copy", self)
	}
	return nil
}

// The cgroup path, a line's last field (`0::/system.slice/<unit>` on cgroup v2), holds the unit's name as a directory.
func inUnit(cgroup, unit string) bool {
	for _, line := range strings.Split(cgroup, "\n") {
		path := line[strings.LastIndex(line, ":")+1:]
		if slices.Contains(strings.Split(path, "/"), unit) {
			return true
		}
	}
	return false
}

func lockUpgrade(dir string, wait time.Duration) (func(), error) {
	path := filepath.Join(dir, upgradeLockFile)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(wait); ; time.Sleep(200 * time.Millisecond) {
		locked, err := filelock.TryLock(file)
		if err != nil {
			file.Close()
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		if locked {
			return func() { _ = filelock.Unlock(file); _ = file.Close() }, nil
		}
		if !time.Now().Before(deadline) {
			file.Close()
			return nil, fmt.Errorf("an upgrade is running here already (it holds %s); its status: %s, its log: %s", path, statusPath(), logPath())
		}
	}
}

type upgradeRun struct {
	log    *os.File
	status UpgradeStatus
}

// A line the log cannot take is printed only: an upgrade half done must go on to its end.
func (r *upgradeRun) say(format string, args ...any) {
	line := nowText() + " " + fmt.Sprintf(format, args...) + "\n"
	_, _ = r.log.WriteString(line)
	fmt.Print(line)
}

func (r *upgradeRun) finish(status, detail string) error {
	r.status.Status, r.status.Detail, r.status.Finished = status, detail, nowText()
	r.say("%s: %s", status, detail)
	written := writeStatus(r.status)
	if written != nil {
		r.say("cannot write %s: %v", statusPath(), written)
	}
	switch status {
	case UpgradeRolledBack:
		return fmt.Errorf("%w: %s", ErrRolledBack, detail)
	case UpgradeRollbackFailed:
		return fmt.Errorf("%w: %s; everything is in %s", ErrRollbackFailed, detail, logPath())
	}
	return written
}

func writeStatus(status UpgradeStatus) error { return writeJSONFile(statusPath(), status) }

func nowText() string { return time.Now().UTC().Format(time.RFC3339) }

func (r *upgradeRun) upgrade(candidate string, wait time.Duration) error {
	r.settle()
	node, before, err := r.readRunningNode()
	var source string
	if err == nil {
		source, err = rollbackSource()
	}
	if err == nil {
		err = r.keepToRollBackTo(source)
	}
	if err != nil {
		return r.finish(UpgradeRolledBack, "nothing was changed: "+err.Error())
	}
	return r.tryBinary(candidate, node, before, wait)
}

// rollback installs source, which Rollback chose before it took the lock and named in the status. A run that took
// source away meanwhile makes the rename fail, and nothing changes.
func (r *upgradeRun) rollback(source string, wait time.Duration) error {
	r.settle()
	node, before, err := r.readRunningNode()
	if err == nil {
		err = r.keepToRollBackTo(source)
	}
	if err != nil {
		return r.finish(UpgradeRolledBack, "nothing was changed: "+err.Error())
	}
	return r.tryBinary(previousPath(), node, before, wait)
}

// keepToRollBackTo moves source, a binary that a run that did not end left in swap, to previous before tryBinary
// writes swap anew: it ran before that run, so upgrade --rollback returns to it.
func (r *upgradeRun) keepToRollBackTo(source string) error {
	if source == previousPath() {
		return nil
	}
	if err := os.Rename(source, previousPath()); err != nil {
		return err
	}
	r.say("moved %s, the binary that ran before a run that did not end, to %s", source, previousPath())
	return nil
}

// rollbackSource is the binary upgrade --rollback installs: previous, unless a run that did not end left in swap a
// binary other than the installed one, the binary that ran before that run.
func rollbackSource() (string, error) {
	left, err := os.ReadFile(swapPath())
	if errors.Is(err, os.ErrNotExist) {
		return previousPath(), nil
	}
	if err != nil {
		return "", err
	}
	current, err := os.ReadFile(installed.binary)
	if err != nil {
		return "", err
	}
	if bytes.Equal(left, current) {
		return previousPath(), nil
	}
	return swapPath(), nil
}

// tryBinary installs binary and restarts the node. The binary it replaces waits in swap and becomes previous, what
// upgrade --rollback returns to, only once the new node is healthy; else it is put back and previous stays as it was.
// Only the binary changes: the service's definition stays as join wrote it, so the binary put back fits it.
func (r *upgradeRun) tryBinary(binary string, node installedNode, before string, wait time.Duration) error {
	previous, swap := previousPath(), swapPath()
	if err := r.stopAndCopy(swap); err != nil {
		return r.startAgain(node, before, wait, "nothing was changed: "+err.Error())
	}
	err := copyFile(binary, installed.binary, 0o755)
	if err == nil {
		r.say("installed %s as %s", binary, installed.binary)
		err = ops.restart()
	}
	if err != nil {
		r.say("install %s as %s and restart the service %s: %v", binary, installed.binary, serviceName, err)
	} else if r.waitHealthy(node, r.status.To, wait) {
		if err := os.Rename(swap, previous); err != nil {
			return r.finish(UpgradeOK, fmt.Sprintf("node %s runs, but node %s stays in %s, not in %s: %v", r.status.To, before, swap, previous, err))
		}
		return r.finish(UpgradeOK, fmt.Sprintf("node %s runs; node %s is kept as %s for upgrade --rollback", r.status.To, before, previous))
	}
	err = r.putBack(swap, node, before, wait)
	if errors.Is(err, ErrRolledBack) {
		_ = os.Remove(swap) // the binary it holds runs again, and previous still holds the older one
	}
	return err
}

// running.json goes once the answer of the order that started this, or of any other, is delivered.
func (r *upgradeRun) settle() {
	running := filepath.Join(installed.stateDir, runningFile)
	for deadline := time.Now().Add(orderWait); exists(running) && time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
	}
	if exists(running) {
		r.say("an order's answer is not delivered after %v (%s): the restarted node answers or sends it", orderWait, running)
	}
}

// A node that is not healthy now stops the run: the check after the restart could not tell a failed upgrade from a
// node that was failing before.
func (r *upgradeRun) readRunningNode() (installedNode, string, error) {
	node, err := readInstalledNode()
	if err != nil {
		return node, "", err
	}
	if missing := node.missing(""); missing != "" {
		return node, "", fmt.Errorf("the node is not healthy now: %s", missing)
	}
	health, err := ops.health(node.addr)
	if err != nil {
		return node, "", err
	}
	r.status.From = health.Version
	r.say("node %s runs as %s and is healthy", health.Version, node.name)
	return node, health.Version, writeStatus(r.status)
}

func (r *upgradeRun) stopAndCopy(keep string) error {
	if err := ops.stop(); err != nil {
		return fmt.Errorf("stop the service %s: %w", serviceName, err)
	}
	r.say("stopped the service %s", serviceName)
	if err := copyFile(installed.binary, keep, 0o755); err != nil {
		return fmt.Errorf("copy %s to %s: %w", installed.binary, keep, err)
	}
	r.say("copied %s to %s", installed.binary, keep)
	return nil
}

// A service that cannot be stopped stops putBack: the node may still run the binary it would replace.
func (r *upgradeRun) putBack(from string, node installedNode, version string, wait time.Duration) error {
	r.say("the end of the node's log:\n%s", ops.logTail())
	if err := ops.stop(); err != nil {
		return r.finish(UpgradeRollbackFailed, fmt.Sprintf("the service %s did not stop (%v), so %s was not put back", serviceName, err, from))
	}
	if err := copyFile(from, installed.binary, 0o755); err != nil {
		return r.finish(UpgradeRollbackFailed, fmt.Sprintf("%s could not be put back: %v", from, err))
	}
	r.say("put back %s as %s", from, installed.binary)
	return r.startAgain(node, version, wait, fmt.Sprintf("the %s to %s did not take; node %s runs again", r.status.Action, r.status.To, version))
}

func (r *upgradeRun) startAgain(node installedNode, version string, wait time.Duration, what string) error {
	if err := ops.restart(); err != nil {
		return r.finish(UpgradeRollbackFailed, fmt.Sprintf("%s, but the service did not start: %v", what, err))
	}
	if !r.waitHealthy(node, version, wait) {
		return r.finish(UpgradeRollbackFailed, fmt.Sprintf("%s, but it is not healthy within %v", what, wait))
	}
	return r.finish(UpgradeRolledBack, what)
}

func (r *upgradeRun) waitHealthy(node installedNode, version string, wait time.Duration) bool {
	r.say("waiting up to %v for node %s to be healthy", wait, version)
	last := ""
	for deadline := time.Now().Add(wait); ; time.Sleep(upgradeProbeEvery) {
		missing := node.missing(version)
		if missing == "" {
			r.say("node %s is healthy; watching it for %v", version, upgradeStable)
			if missing = node.stayedUp(); missing == "" {
				r.say("node %s stayed up", version)
				return true
			}
		}
		if missing != last {
			r.say("not healthy yet: %s", missing)
			last = missing
		}
		if !time.Now().Before(deadline) {
			r.say("node %s is not healthy within %v: %s", version, wait, missing)
			return false
		}
	}
}

type installedNode struct {
	name    string
	nodeKey string
	addr    string // the health address
}

func readInstalledNode() (installedNode, error) {
	cfg, err := loadConfig(installed.stateDir)
	if err != nil {
		return installedNode{}, err
	}
	priv, err := readNodeKey(installed.stateDir)
	if err != nil {
		return installedNode{}, err
	}
	return installedNode{name: cfg.Name, nodeKey: publicKeyText(priv), addr: cfg.HealthAddr}, nil
}

// missing is "" when the node is healthy as check sees it and runs version (any, when ""), else what is missing.
func (n installedNode) missing(version string) string {
	if running, line := ops.state(); !running {
		return line
	}
	health, err := ops.health(n.addr)
	if err != nil {
		return fmt.Sprintf("/health on %s: %v", n.addr, err)
	}
	if health.Name != n.name || health.NodeKey != n.nodeKey {
		return fmt.Sprintf("/health on %s answers as %s with node key %s", n.addr, health.Name, health.NodeKey)
	}
	if !health.HubUp {
		return "the node's channel to the hub is not joined"
	}
	if version != "" && health.Version != version {
		return fmt.Sprintf("node %s answers, not %s", health.Version, version)
	}
	return ""
}

func (n installedNode) stayedUp() string {
	for end := time.Now().Add(upgradeStable); time.Now().Before(end); time.Sleep(time.Second) {
		if running, line := ops.state(); !running {
			return "it stopped within " + upgradeStable.String() + ": " + line
		}
		if health, err := ops.health(n.addr); err != nil || health.NodeKey != n.nodeKey {
			return fmt.Sprintf("/health on %s stopped answering within %v", n.addr, upgradeStable)
		}
	}
	return ""
}

func findInstall() error {
	var missing []string
	if !serviceInstalled() {
		missing = append(missing, "the service "+serviceName)
	}
	if !exists(installed.binary) {
		missing = append(missing, installed.binary)
	}
	for _, path := range []string{filepath.Join(installed.stateDir, configFile), filepath.Join(installed.stateDir, nodeKeyFile)} {
		if !exists(path) {
			missing = append(missing, path)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("no installed node is here (missing: %s); install one with join", strings.Join(missing, ", "))
	}
	return requireRootOnly(installed.binary)
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// checkSpace: beside the state goes a copy of the installed binary, over it the replacement.
func checkSpace(replacement string) error {
	need := int64(upgradeSpare)
	for _, path := range []string{installed.binary, replacement} {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		need += info.Size()
	}
	for _, dir := range []string{filepath.Dir(installed.stateDir), filepath.Dir(installed.binary)} {
		free, err := freeBytes(dir)
		if err != nil {
			return fmt.Errorf("the free space in %s: %w", dir, err)
		}
		if free < need {
			return fmt.Errorf("not enough disk: %s has %d MiB free, the copies of the installed and the new binary need %d MiB", dir, free>>20, need>>20)
		}
	}
	return nil
}

// Running `version` also shows that the binary runs on this OS and arch.
func binaryVersion(binary string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), versionWait)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, "version").Output()
	version := strings.TrimSpace(string(out))
	if err != nil || version == "" || strings.ContainsAny(version, "\r\n") {
		return "", fmt.Errorf("%s version printed %q (%v): it is not a device-access binary for this OS and arch", binary, version, err)
	}
	return version, nil
}

// Reads only the last 64 KiB: nothing rotates the node's log on macOS and Windows.
func fileTail(path string, lines int) string {
	file, err := os.Open(path)
	if err != nil {
		return err.Error()
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err.Error()
	}
	tail := make([]byte, min(info.Size(), 64<<10))
	if _, err := file.ReadAt(tail, info.Size()-int64(len(tail))); err != nil {
		return err.Error()
	}
	all := strings.Split(strings.TrimRight(string(tail), "\n"), "\n")
	return strings.Join(all[max(0, len(all)-lines):], "\n")
}
