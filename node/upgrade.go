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

// The upgrade of an installed node to another binary, and the way back (docs/reference.md, "Updating and rolling
// back"). `upgrade --binary PATH`, as root or Administrator, is the supervisor: it stops the service, snapshots
// everything the install owns into <state dir>.prev (snapshot.go), installs the binary in this layout (over the
// layout of 16b7710 too), starts the service and waits until the new node is healthy; when it is not, it puts the
// snapshot back (all but the state directory, which stays the running node's), starts the node that ran before and waits until that one is healthy. `upgrade --rollback` swaps the
// install with the snapshot, so a second rollback returns to the newer one. Each run replaces status.json and appends
// to upgrade.log in <state dir>.upgrade, which neither a snapshot nor a restore touches, so the CLI reads both through
// exec whichever node runs then.
//
// A supervisor started through exec must not run inside the node's service, which it stops: --detach checks what it
// can at once, starts the same command from a copy of this binary outside the service and returns. Each
// service_<os>.go declares, besides what install.go lists:
//
//	restartService()    (re)start the service from its definition as it is now, a restored one too
//	stopService()       stop the service and wait for its process to end
//	serviceInstalled()  whether the service is installed
//	detachUpgrade(...)  start the supervisor outside the service, so that it outlives the service's stop
//	nodeLogTail()       the end of the node's log
//
// A run reaches the service manager through ops (deviceOps), which a test replaces.

const (
	// DefaultUpgradeWait is how long a new or a restored node has to become healthy.
	DefaultUpgradeWait = 2 * time.Minute
	// orderWait bounds the wait for the node to finish the order that is running (settle).
	orderWait = time.Minute
	// upgradeLockWait: a detached supervisor waits this long for the lock, which its detacher holds until it has
	// written the status.
	upgradeLockWait = 30 * time.Second
	// upgradeSpare is the free space an upgrade leaves beyond the snapshot and the new binary.
	upgradeSpare = 32 << 20
	// versionWait bounds `<binary> version`.
	versionWait = 30 * time.Second

	upgradeStatusFile = "status.json"
	upgradeLogFile    = "upgrade.log"
	upgradeLockFile   = "lock"
	supervisorFile    = "supervisor"
)

// The waits of a run, variables so that a test does not wait them out.
var (
	// upgradeSettle: once that order's answer is on disk, the supervisor waits this long before it stops the node,
	// which meanwhile sends the answer.
	upgradeSettle = 3 * time.Second
	// upgradeStable: a healthy node must keep running and answering this long before it counts.
	upgradeStable     = 10 * time.Second
	upgradeProbeEvery = 3 * time.Second
)

// deviceOps is what a run asks of the OS: the service manager (each service_<os>.go) and the direct port. A test
// puts its own in ops, so that putBack, rollback and upgrade run on temporary directories without a service.
type deviceOps struct {
	stop    func() error                       // stop the service and wait for its process to end
	start   func() error                       // write the service's definition and (re)start it
	restart func() error                       // (re)start the service from its definition as it is now
	state   func() (running bool, line string) // whether the service runs, and a line that says so
	health  func() (healthReply, error)        // what the direct port answers
	logTail func() string                      // the end of the node's log
}

var ops = deviceOps{
	stop: stopService, start: startService, restart: restartService, state: serviceState,
	health: func() (healthReply, error) { return readHealth(installDirect) }, logTail: nodeLogTail,
}

// The values of UpgradeStatus.Status.
const (
	UpgradeRunning        = "running"
	UpgradeOK             = "ok"          // the new install (or, for a rollback, the one before) runs and is healthy
	UpgradeRolledBack     = "rolled-back" // it did not take: the install that ran before runs again, healthy
	UpgradeRollbackFailed = "rollback-failed"
)

// UpgradeStatus is status.json, which each run replaces as it goes.
type UpgradeStatus struct {
	Status   string `json:"status"`
	Action   string `json:"action"` // upgrade or rollback
	From     string `json:"from"`   // the node version that ran before, as its board record says; "" until read
	To       string `json:"to"`     // the version this run installs
	Started  string `json:"started"`
	Finished string `json:"finished,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// ErrRolledBack and ErrRollbackFailed end a run whose status says so: exit 1 and exit 2 of `upgrade`.
var (
	ErrRolledBack     = errors.New("rolled back")
	ErrRollbackFailed = errors.New("rollback failed")
)

// DeviceFiles are the paths the CLI's update and rollback name in their exec orders, as the device's shell takes
// them: /bin/sh, or on Windows cmd.exe, which expands %ProgramFiles% and %ProgramData%.
type DeviceFiles struct {
	Binary     string // the installed binary
	Supervisor string // the copy of the binary the last detached upgrade ran from (startDetached)
	Status     string // the upgrade's status.json
	Log        string // the upgrade's log
}

// DeviceFilesOf are the DeviceFiles of a device whose info says os goos (Go's name: linux, darwin, windows).
// TestTheCLINamesTheUpgradeFilesOfThisOS checks them against the paths of the OS the tests run on.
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

// supervisorPath is where startDetached keeps the copy it runs: outside every path a restore replaces, so that it
// is still there after a rollback to the layout of 16b7710, whose binary has no upgrade, and runs the next rollback.
func supervisorPath() string {
	path := filepath.Join(installed.upgradeDir(), supervisorFile)
	if runtime.GOOS == "windows" {
		path += ".exe" // CreateProcess runs a file without an extension as <name>.exe
	}
	return path
}

// Upgrade is `upgrade --binary PATH [--wait] [--detach]`. Before anything changes it checks root, the binary (its
// `version`), the install and the free space; detached, it then starts the supervisor and returns.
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

// Rollback is `upgrade --rollback [--wait] [--detach]`: it swaps the install with the snapshot in <state dir>.prev.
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

// startDetached copies this binary into <state dir>.upgrade (supervisorPath) and starts the supervisor from the copy
// outside the node's service: the copy, because a rollback replaces the installed binary, which Windows does not
// allow while it runs. Run from that copy already (a rollback from the layout of 16b7710), it copies nothing. It
// holds the lock until it has written the status "running", so that the CLI never reads the status of an earlier
// run, and the supervisor waits for it.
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

// startInBackground starts the program with stdin and stdout on the null device and stderr appended to the log, and
// does not wait for it (detachUpgrade on macOS and Windows).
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

// supervise runs one upgrade or rollback under the lock, with its status and log.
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

// refuseReplacingSelf: Windows does not let a running .exe be replaced, so there a supervisor must not run from a
// path the install owns (--detach runs a copy).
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

// inUnit says whether the text of /proc/<pid>/cgroup places the process in the systemd unit: its cgroup path (the
// last field of a line, `0::/system.slice/<unit>` on cgroup v2) holds the unit's name as a directory.
func inUnit(cgroup, unit string) bool {
	for _, line := range strings.Split(cgroup, "\n") {
		path := line[strings.LastIndex(line, ":")+1:]
		if slices.Contains(strings.Split(path, "/"), unit) {
			return true
		}
	}
	return false
}

// lockUpgrade takes the lock of the upgrade directory, waiting up to wait for it, and returns its release. One
// upgrade at a time: a second fails loud.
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

// upgradeRun is one run of the supervisor: its log and its status.
type upgradeRun struct {
	log    *os.File
	status UpgradeStatus
}

// say appends a line to the upgrade's log and prints it. A line the log cannot take is printed only: an upgrade
// half done must go on to its end.
func (r *upgradeRun) say(format string, args ...any) {
	line := now() + " " + fmt.Sprintf(format, args...) + "\n"
	_, _ = r.log.WriteString(line)
	fmt.Print(line)
}

// finish writes the outcome to the status and the log, and returns what upgrade exits with.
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

// upgrade installs the candidate and keeps it when the new node is healthy within wait; else it puts the snapshot
// back (putBack).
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

// rollback swaps the install with the snapshot in <state dir>.prev: the running install goes into <state dir>.swap,
// the snapshot is put back, and when that node is healthy the swap becomes the snapshot; else the running install
// comes back from the swap.
//
// The state directory stays the running node's: the snapshot's is as old as the last upgrade, and putting it back
// would drop every answer given since, so that an order answered then would run again when its sender or anyone who
// saw it on a relay sends it again within its 10 minutes (node.go, handled; this rollback's own order first), and the
// revocations taken since would be lost until the next fetch of the owner record. Every version so far keeps the
// same state (CONTRACT.md, "State on disk"); an older node that cannot read it is not healthy, and the running
// install comes back. (On Windows node.env lies in the state directory and stays too: no version changes it.)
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

// replaceDir moves the directory from over to.
func replaceDir(from, to string) error {
	if err := os.RemoveAll(to); err != nil {
		return err
	}
	return os.Rename(from, to)
}

// settle waits until the node has written its answer to the order that started this, then upgradeSettle more for
// the answer to go out. The node removes running.json once the answer is on disk (node.go, commit; the node of
// 16b7710 does the same, CONTRACT.md "State on disk" 4), and an answer on disk outlives the restart: the next node
// gives it to the sender's next copy of the order. A restart while running.json is there would answer that order
// "interrupted" instead, so the wait for it comes first, up to orderWait; an order of someone else that still runs
// after that is answered so.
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

// readRunningNode reads the running node's name, key and gateways, and its newest record on the board: the version
// it runs, and the timestamp a restarted node's record must be newer than. Without the board nothing goes on: the
// health check after the restart needs it.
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

// stopAndSnapshot stops the service and takes the snapshot of the install into dir.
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

// putBack restores the snapshot in dir over a node that is not healthy, and starts the node it holds again. The
// state directory stays the running node's, as in rollback: the node that was tried may have answered orders, and the
// snapshot's state knows nothing of them, so that an order answered then would run again when its sender sends it
// again. A service that cannot be stopped stops putBack: a node that may still run is writing the state.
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

// startAgain starts the service of the install as it is now (put back, or never changed) and waits until its node
// is healthy: rolled-back, saying what, or rollback-failed.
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

// waitHealthy probes the node until it is healthy and stays so for upgradeStable, or wait has passed. It logs what
// is missing whenever that changes.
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

// installedNode is what a health check of the install needs: its name, its key and the gateways of its board.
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

// boardRecord is the newest device record the gateways serve under the node key.
func (n installedNode) boardRecord() (records.Device, error) {
	client := &pkarr.Client{Gateways: n.gateways, HTTP: pkarr.HTTPClient()}
	packet, results := client.GetNewest(context.Background(), n.key)
	if packet == nil {
		return records.Device{}, fmt.Errorf("no gateway serves it (%s)", pkarr.ResultsText(results))
	}
	return records.ParseDevice(n.key, *packet)
}

// missing is "" when the node is healthy, as check sees it: the service runs, the direct port answers with the
// node's name and key, a relay holds its subscription, and the board serves a record newer than after, published by
// the version (any version when it is ""). Else it says what is missing.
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

// stayedUp is "" when the service keeps running and the direct port keeps answering with the node's key for
// upgradeStable; else what failed.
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

// findInstall fails, naming what is missing, unless an installed node is here: the service, a binary (of this layout
// or the earlier one), node.env and the node key.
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

// checkSpace fails unless the file systems of the snapshots and of the binary each have room for a snapshot of the
// install, the candidate ("" for none) and upgradeSpare.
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

// binaryVersion is what `<binary> version` prints: one line, which also shows that it runs on this OS and arch.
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

// fileTail is the last lines of a file, read from its last 64 KiB (nothing rotates the node's log on macOS and
// Windows), or why it cannot be read.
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
