package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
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

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
	"github.com/litvak-daniil/agent-device-access/internal/filelock"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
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
	// Once that order's answer is on disk, the node gets this long to send it before the stop.
	upgradeSettle     = 3 * time.Second
	upgradeStable     = 10 * time.Second
	upgradeProbeEvery = 3 * time.Second
)

// A test replaces ops, so that a run works on temporary directories without a service.
type deviceOps struct {
	stop    func() error
	start   func() error
	restart func() error
	state   func() (running bool, line string)
	health  func() (healthReply, error)
	logTail func() string
}

var ops = deviceOps{
	stop: stopService, start: startService, restart: restartService, state: serviceState,
	health: func() (healthReply, error) { return readHealth(installDirect) }, logTail: nodeLogTail,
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
	Binary     string
	Supervisor string // the copy a detached upgrade runs from
	Status     string
	Log        string
}

func DeviceFilesOf(goos string) (DeviceFiles, error) {
	unixFiles := func(stateDir string) DeviceFiles {
		dir := stateDir + ".upgrade/"
		return DeviceFiles{Binary: "/usr/local/bin/device-access", Supervisor: dir + supervisorFile, Status: dir + upgradeStatusFile, Log: dir + upgradeLogFile}
	}
	switch goos {
	case "linux":
		return unixFiles("/var/lib/device-access"), nil
	case "darwin":
		return unixFiles("/var/db/device-access"), nil
	case "windows":
		dir := `%ProgramData%\device-access.upgrade\`
		return DeviceFiles{Binary: `%ProgramFiles%\device-access\device-access.exe`, Supervisor: dir + supervisorFile + ".exe",
			Status: dir + upgradeStatusFile, Log: dir + upgradeLogFile}, nil
	}
	return DeviceFiles{}, fmt.Errorf("no install of device-access is known on %q", goos)
}

func statusPath() string { return filepath.Join(installed.upgradeDir(), upgradeStatusFile) }
func logPath() string    { return filepath.Join(installed.upgradeDir(), upgradeLogFile) }

// Outside every path a restore replaces, so that it survives a rollback to an older layout and runs the next rollback.
func supervisorPath() string {
	path := filepath.Join(installed.upgradeDir(), supervisorFile)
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

// Rollback swaps the install with the snapshot in <state dir>.prev.
func Rollback(wait time.Duration, detach bool) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if err := findInstall(); err != nil {
		return err
	}
	previous, err := readManifest(installed.prevDir())
	if err != nil {
		return fmt.Errorf("nothing to roll back to: %w", err)
	}
	if err := checkSpace(""); err != nil {
		return err
	}
	status := UpgradeStatus{Action: "rollback", To: previous.Version}
	if detach {
		return startDetached(status, "upgrade", "--rollback", "--wait", wait.String())
	}
	return supervise(status, func(r *upgradeRun) error { return r.rollback(wait) })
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
	status.Status, status.Started = UpgradeRunning, now()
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
	r.status.Status, r.status.Started = UpgradeRunning, now()
	r.say("%s to %s by %s %s (pid %d)", status.Action, status.To, os.Args[0], Version, os.Getpid())
	if err := writeStatus(r.status); err != nil {
		return err
	}
	return work(r)
}

// Windows does not let a running .exe be replaced, so a supervisor must not run from a path the install owns.
func refuseReplacingSelf() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if runtime.GOOS == "windows" && slices.ContainsFunc(installed.owned, func(path string) bool { return strings.EqualFold(path, self) }) {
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
	line := now() + " " + fmt.Sprintf(format, args...) + "\n"
	_, _ = r.log.WriteString(line)
	fmt.Print(line)
}

func (r *upgradeRun) finish(status, detail string) error {
	r.status.Status, r.status.Detail, r.status.Finished = status, detail, now()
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

func writeStatus(status UpgradeStatus) error {
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	return atomicfile.Write(statusPath(), append(raw, '\n'), 0o600)
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func (r *upgradeRun) upgrade(candidate string, wait time.Duration) error {
	r.settle()
	node, before, err := r.readRunningNode()
	if err != nil {
		return r.finish(UpgradeRolledBack, "nothing was changed: "+err.Error())
	}
	prev := installed.prevDir()
	if err := r.stopAndSnapshot(prev, before.NodeVersion); err != nil {
		return r.startAgain(node, before.NodeVersion, wait, "nothing was changed: "+err.Error())
	}
	err = copyFile(candidate, installed.binary, 0o755)
	if err == nil {
		err = ops.start()
	}
	if err != nil {
		r.say("install %s as %s: %v", candidate, installed.binary, err)
		return r.putBack(prev, node, before.NodeVersion, wait)
	}
	r.say("installed %s as %s and started the service %s", candidate, installed.binary, serviceName)
	if !r.waitHealthy(node, r.status.To, before.Timestamp, wait) {
		return r.putBack(prev, node, before.NodeVersion, wait)
	}
	if installed.earlier != "" {
		if err := os.Remove(installed.earlier); err == nil {
			r.say("removed %s, the binary of the earlier layout", installed.earlier)
		} else if !errors.Is(err, os.ErrNotExist) {
			r.say("could not remove %s, the binary of the earlier layout: %v", installed.earlier, err)
		}
	}
	return r.finish(UpgradeOK, fmt.Sprintf("node %s runs; the install of node %s is kept in %s for upgrade --rollback", r.status.To, before.NodeVersion, prev))
}

// The state directory stays the running node's: the snapshot's would drop the answers and revocations taken since.
func (r *upgradeRun) rollback(wait time.Duration) error {
	r.settle()
	prev, swap := installed.prevDir(), installed.swapDir()
	node, before, err := r.readRunningNode()
	if err != nil {
		return r.finish(UpgradeRolledBack, "nothing was changed: "+err.Error())
	}
	if err := r.stopAndSnapshot(swap, before.NodeVersion); err != nil {
		return r.startAgain(node, before.NodeVersion, wait, "nothing was changed: "+err.Error())
	}
	_, err = restoreSnapshot(prev, installed.stateDir)
	if err == nil {
		r.say("put back the install from %s, keeping the state %s", prev, installed.stateDir)
		err = ops.restart()
	}
	if err != nil {
		r.say("roll back to %s: %v", prev, err)
	} else if r.waitHealthy(node, r.status.To, before.Timestamp, wait) {
		if err := replaceDir(swap, prev); err != nil {
			return r.finish(UpgradeOK, fmt.Sprintf("node %s runs, but the install of node %s stays in %s, not in %s: %v", r.status.To, before.NodeVersion, swap, prev, err))
		}
		return r.finish(UpgradeOK, fmt.Sprintf("node %s runs; the install of node %s is kept in %s for upgrade --rollback", r.status.To, before.NodeVersion, prev))
	}
	err = r.putBack(swap, node, before.NodeVersion, wait)
	if errors.Is(err, ErrRolledBack) {
		_ = os.RemoveAll(swap) // the install it holds runs again, and prev still holds the older one
	}
	return err
}

func replaceDir(from, to string) error {
	if err := os.RemoveAll(to); err != nil {
		return err
	}
	return os.Rename(from, to)
}

// A restart while running.json is there would answer that order "interrupted", so its answer is awaited first.
func (r *upgradeRun) settle() {
	running := filepath.Join(installed.stateDir, runningFile)
	for deadline := time.Now().Add(orderWait); exists(running) && time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
	}
	if exists(running) {
		r.say("an order still runs after %v (%s): the restart answers it \"interrupted\"", orderWait, running)
	}
	r.say("waiting %v, so that the node sends its answer to the order that started this", upgradeSettle)
	time.Sleep(upgradeSettle)
}

// Without the board nothing goes on: the health check after the restart needs it.
func (r *upgradeRun) readRunningNode() (installedNode, records.Device, error) {
	node, err := readInstalledNode()
	if err != nil {
		return node, records.Device{}, err
	}
	record, err := node.boardRecord()
	if err != nil {
		return node, record, fmt.Errorf("the board does not serve this node's record now, and the check after the restart needs it: %w", err)
	}
	r.status.From = record.NodeVersion
	r.say("node %s runs as %s; the board serves its record of %s", record.NodeVersion, node.name, time.UnixMicro(int64(record.Timestamp)).UTC().Format(time.RFC3339))
	return node, record, writeStatus(r.status)
}

func (r *upgradeRun) stopAndSnapshot(dir, version string) error {
	if err := ops.stop(); err != nil {
		return fmt.Errorf("stop the service %s: %w", serviceName, err)
	}
	r.say("stopped the service %s", serviceName)
	if err := takeSnapshot(dir, installed.owned, version, time.Now()); err != nil {
		return fmt.Errorf("snapshot into %s: %w", dir, err)
	}
	r.say("snapshot of %s in %s", strings.Join(installed.owned, ", "), dir)
	return nil
}

// A service that cannot be stopped stops putBack: a node that may still run is writing the state.
func (r *upgradeRun) putBack(dir string, node installedNode, version string, wait time.Duration) error {
	r.say("the end of the node's log:\n%s", ops.logTail())
	if err := ops.stop(); err != nil {
		return r.finish(UpgradeRollbackFailed, fmt.Sprintf("the service %s did not stop (%v), so %s was not put back: a node that may run is writing the state", serviceName, err, dir))
	}
	if _, err := restoreSnapshot(dir, installed.stateDir); err != nil {
		return r.finish(UpgradeRollbackFailed, fmt.Sprintf("%s could not be put back: %v", dir, err))
	}
	r.say("put back the install from %s, keeping the state %s", dir, installed.stateDir)
	return r.startAgain(node, version, wait, fmt.Sprintf("the %s to %s did not take; node %s runs again", r.status.Action, r.status.To, version))
}

func (r *upgradeRun) startAgain(node installedNode, version string, wait time.Duration, what string) error {
	var after uint64
	if record, err := node.boardRecord(); err == nil {
		after = record.Timestamp
	}
	if err := ops.restart(); err != nil {
		return r.finish(UpgradeRollbackFailed, fmt.Sprintf("%s, but the service did not start: %v", what, err))
	}
	if !r.waitHealthy(node, version, after, wait) {
		return r.finish(UpgradeRollbackFailed, fmt.Sprintf("%s, but it is not healthy within %v", what, wait))
	}
	return r.finish(UpgradeRolledBack, what)
}

func (r *upgradeRun) waitHealthy(node installedNode, version string, after uint64, wait time.Duration) bool {
	r.say("waiting up to %v for node %s to be healthy", wait, version)
	last := ""
	for deadline := time.Now().Add(wait); ; time.Sleep(upgradeProbeEvery) {
		missing := node.missing(version, after)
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
	name     string
	key      ed25519.PublicKey
	gateways []string
}

func readInstalledNode() (installedNode, error) {
	env, err := readEnvFile(installed.envFile)
	if err != nil {
		return installedNode{}, err
	}
	priv, err := readNodeKey(filepath.Join(installed.stateDir, nodeKeyFile))
	if err != nil {
		return installedNode{}, err
	}
	return installedNode{name: env["NODE_NAME"], key: priv.Public().(ed25519.PublicKey), gateways: wire.CommaList(env["PKARR_GATEWAYS"])}, nil
}

func (n installedNode) boardRecord() (records.Device, error) {
	client := &pkarr.Client{Gateways: n.gateways, HTTP: pkarr.HTTPClient()}
	packet, results := client.GetNewest(context.Background(), n.key)
	if packet == nil {
		return records.Device{}, fmt.Errorf("no gateway serves it (%s)", pkarr.ResultsText(results))
	}
	return records.ParseDevice(n.key, *packet)
}

// missing is "" when the node is healthy as check sees it, else what is missing.
func (n installedNode) missing(version string, after uint64) string {
	if running, line := ops.state(); !running {
		return line
	}
	health, err := ops.health()
	if err != nil {
		return fmt.Sprintf("the direct port %s: %v", installDirect, err)
	}
	if health.Name != n.name || health.NodeKey != wire.B64(n.key) {
		return fmt.Sprintf("the direct port %s answers as %s with node key %s", installDirect, health.Name, health.NodeKey)
	}
	if !health.LinkUp {
		return "no relay holds the node's subscription yet"
	}
	record, err := n.boardRecord()
	if err != nil {
		return "the device record on the board: " + err.Error()
	}
	if record.Timestamp <= after {
		return fmt.Sprintf("the board serves the record node %s published before the restart", record.NodeVersion)
	}
	if version != "" && record.NodeVersion != version {
		return fmt.Sprintf("the board serves a record of node %s, not of %s", record.NodeVersion, version)
	}
	return ""
}

func (n installedNode) stayedUp() string {
	for end := time.Now().Add(upgradeStable); time.Now().Before(end); time.Sleep(time.Second) {
		if running, line := ops.state(); !running {
			return "it stopped within " + upgradeStable.String() + ": " + line
		}
		if health, err := ops.health(); err != nil || health.NodeKey != wire.B64(n.key) {
			return fmt.Sprintf("the direct port %s stopped answering within %v", installDirect, upgradeStable)
		}
	}
	return ""
}

func findInstall() error {
	var missing []string
	if !serviceInstalled() {
		missing = append(missing, "the service "+serviceName)
	}
	if !exists(installed.binary) && (installed.earlier == "" || !exists(installed.earlier)) {
		missing = append(missing, installed.binary)
	}
	for _, path := range []string{installed.envFile, filepath.Join(installed.stateDir, nodeKeyFile)} {
		if !exists(path) {
			missing = append(missing, path)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("no installed node of a layout this binary knows is here (missing: %s); install one with join", strings.Join(missing, ", "))
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func checkSpace(candidate string) error {
	need := int64(upgradeSpare)
	for _, path := range append(slices.Clone(installed.owned), candidate) {
		if path == "" {
			continue
		}
		size, err := pathSize(path)
		if err != nil {
			return err
		}
		need += size
	}
	for _, dir := range []string{filepath.Dir(installed.stateDir), filepath.Dir(installed.binary)} {
		if !exists(dir) {
			dir = filepath.Dir(dir)
		}
		free, err := freeBytes(dir)
		if err != nil {
			return fmt.Errorf("the free space in %s: %w", dir, err)
		}
		if free < need {
			return fmt.Errorf("not enough disk: %s has %d MiB free, the snapshot of the install and the new binary need %d MiB", dir, free>>20, need>>20)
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
