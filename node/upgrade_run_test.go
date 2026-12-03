package node

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The stand-in node's binary content is its version; "sick" starts and answers an order but is never healthy.
type upgradeRig struct {
	t      *testing.T
	binary string
	state  string
	run    *upgradeRun
	// failStopFrom: the n-th stop and the ones after it fail; 0 never.
	failStopFrom int
	stops        int
	running      bool
	version      string // what /health reports
}

func newUpgradeRig(t *testing.T) *upgradeRig {
	t.Helper()
	root := t.TempDir()
	rig := &upgradeRig{t: t, binary: filepath.Join(root, "bin", "device-access"), state: filepath.Join(root, "lib", "device-access")}
	write(t, rig.binary, "v-old", 0o755)
	writeNodeFiles(t, rig.state, "http://127.0.0.1:9", joinedLogin)
	write(t, filepath.Join(rig.state, answersFile), "{\"order_id\":\"1\"}\n", 0o600)

	previousInstalled, previousOps := installed, ops
	previousStable, previousProbe := upgradeStable, upgradeProbeEvery
	t.Cleanup(func() {
		installed, ops = previousInstalled, previousOps
		upgradeStable, upgradeProbeEvery = previousStable, previousProbe
	})
	installed = installPaths{binary: rig.binary, stateDir: rig.state}
	upgradeStable, upgradeProbeEvery = time.Millisecond, 10*time.Millisecond
	ops = deviceOps{
		stop: rig.stop, restart: rig.restart, state: rig.serviceState, health: rig.health, logTail: func() string { return "the node's log" },
	}
	mkdir(t, installed.upgradeDir(), 0o700)
	logFile, err := os.Create(filepath.Join(t.TempDir(), "upgrade.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logFile.Close() })
	rig.run = &upgradeRun{log: logFile, status: UpgradeStatus{Action: "upgrade", Status: UpgradeRunning}}
	rig.startNode()
	return rig
}

func (r *upgradeRig) startNode() {
	r.t.Helper()
	content, _ := os.ReadFile(r.binary)
	version, _, _ := strings.Cut(string(content), " ")
	r.running = version != ""
	if !r.running {
		return
	}
	r.version = version
	if version == "sick" {
		r.version = "another-version"
	}
	answers, err := os.OpenFile(filepath.Join(r.state, answersFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		r.t.Fatal(err)
	}
	defer answers.Close()
	fmt.Fprintf(answers, "{\"order_id\":\"ran-%s\"}\n", version)
}

func (r *upgradeRig) stop() error {
	r.stops++
	if r.failStopFrom != 0 && r.stops >= r.failStopFrom {
		return errors.New("the service manager did not stop it")
	}
	r.running = false
	return nil
}

func (r *upgradeRig) restart() error { r.startNode(); return nil }

func (r *upgradeRig) serviceState() (bool, string) {
	return r.running, fmt.Sprintf("running %v", r.running)
}

func (r *upgradeRig) health(addr string) (healthReply, error) {
	if !r.running {
		return healthReply{}, errors.New("connection refused")
	}
	if addr != DefaultHealthAddr {
		return healthReply{}, fmt.Errorf("asked %s, not the address in node.json", addr)
	}
	return healthReply{Name: "box", NodeKey: publicKeyText(nodePriv), HubUp: true, Version: r.version}, nil
}

func (r *upgradeRig) candidate(content string) string {
	r.run.status.To = content
	path := filepath.Join(r.t.TempDir(), "candidate")
	write(r.t, path, content, 0o755)
	return path
}

func (r *upgradeRig) answers() string {
	raw, err := os.ReadFile(filepath.Join(r.state, answersFile))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(raw)
}

func (r *upgradeRig) file(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(raw)
}

func TestAnUpgradeThatDoesNotTakeKeepsTheAnswersOfTheNodeItTried(t *testing.T) {
	r := newUpgradeRig(t)
	err := r.run.upgrade(r.candidate("sick"), 300*time.Millisecond)
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("the upgrade ended with %v, want rolled back", err)
	}
	if got := r.file(r.binary); got != "v-old" {
		t.Errorf("the binary is %q", got)
	}
	if got, want := r.answers(), "{\"order_id\":\"1\"}\n{\"order_id\":\"ran-v-old\"}\n{\"order_id\":\"ran-sick\"}\n{\"order_id\":\"ran-v-old\"}\n"; got != want {
		t.Errorf("the answers are\n%s\nwant (the answer of the sick node among them)\n%s", got, want)
	}
	if !r.running || r.status() != UpgradeRolledBack {
		t.Errorf("the node runs: %v, the status is %q", r.running, r.status())
	}
}

func (r *upgradeRig) status() string { return r.run.status.Status }

// rollback rolls back to the binary Rollback picks, which must be the version to.
func (r *upgradeRig) rollback(to string, wait time.Duration) error {
	r.t.Helper()
	source, err := rollbackSource()
	if err != nil {
		r.t.Fatal(err)
	}
	if got := r.file(source); got != to {
		r.t.Fatalf("the rollback would install %s, which holds %q, not %q", source, got, to)
	}
	r.run.status = UpgradeStatus{Action: "rollback", Status: UpgradeRunning, To: to}
	return r.run.rollback(source, wait)
}

func TestAnUpgradeThatCannotStopTheServiceAfterTheTrialDoesNotTouchTheInstall(t *testing.T) {
	r := newUpgradeRig(t)
	r.failStopFrom = 2 // the first stop is the upgrade's own
	err := r.run.upgrade(r.candidate("sick"), 300*time.Millisecond)
	if !errors.Is(err, ErrRollbackFailed) || r.status() != UpgradeRollbackFailed {
		t.Fatalf("the upgrade ended with %v, status %q", err, r.status())
	}
	if got := r.file(r.binary); got != "sick" {
		t.Errorf("the install was put back over a service that did not stop: the binary is %q", got)
	}
	if got, want := r.answers(), "{\"order_id\":\"1\"}\n{\"order_id\":\"ran-v-old\"}\n{\"order_id\":\"ran-sick\"}\n"; got != want {
		t.Errorf("the answers are\n%s\nwant\n%s", got, want)
	}
}

func TestRollbackKeepsTheStateAndTheSecondOneReturns(t *testing.T) {
	r := newUpgradeRig(t)
	if err := r.run.upgrade(r.candidate("v-new"), time.Second); err != nil || r.status() != UpgradeOK {
		t.Fatalf("the upgrade: %v, status %q", err, r.status())
	}
	if got := r.file(r.binary); got != "v-new" {
		t.Fatalf("after the upgrade the binary is %q", got)
	}
	if err := r.rollback("v-old", time.Second); err != nil || r.status() != UpgradeOK {
		t.Fatalf("the rollback: %v, status %q", err, r.status())
	}
	if got := r.file(r.binary); got != "v-old" {
		t.Fatalf("after the rollback the binary is %q", got)
	}
	if err := r.rollback("v-new", time.Second); err != nil || r.status() != UpgradeOK {
		t.Fatalf("the second rollback: %v, status %q", err, r.status())
	}
	if got := r.file(r.binary); got != "v-new" {
		t.Fatalf("after the second rollback the binary is %q", got)
	}
	want := "{\"order_id\":\"1\"}\n{\"order_id\":\"ran-v-old\"}\n{\"order_id\":\"ran-v-new\"}\n{\"order_id\":\"ran-v-old\"}\n{\"order_id\":\"ran-v-new\"}\n"
	if got := r.answers(); got != want {
		t.Fatalf("the answers are\n%s\nwant\n%s", got, want)
	}
	if got := r.file(previousPath()); got != "v-old" {
		t.Fatalf("after the second rollback the previous binary is %q", got)
	}
	if _, err := os.Lstat(swapPath()); !os.IsNotExist(err) {
		t.Fatalf("the swap stays: %v", err)
	}
}

func TestAnUpgradeThatDoesNotTakeLeavesTheBinaryToRollBackTo(t *testing.T) {
	r := newUpgradeRig(t)
	write(t, previousPath(), "v-older", 0o755) // what the upgrade to v-old replaced
	if err := r.run.upgrade(r.candidate("sick"), 300*time.Millisecond); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("the upgrade ended with %v, want rolled back", err)
	}
	if got := r.file(r.binary); got != "v-old" {
		t.Errorf("the binary is %q", got)
	}
	if got := r.file(previousPath()); got != "v-older" {
		t.Errorf("after an upgrade that did not take the previous binary is %q, want v-older", got)
	}
	if _, err := os.Lstat(swapPath()); !os.IsNotExist(err) {
		t.Errorf("the swap stays: %v", err)
	}
	if err := r.rollback("v-older", time.Second); err != nil || r.file(r.binary) != "v-older" || r.file(previousPath()) != "v-old" {
		t.Fatalf("the rollback after it: %v, the binary %q, the previous one %q", err, r.file(r.binary), r.file(previousPath()))
	}
}

// A run cut after it installed its binary (the supervisor killed, the power gone) leaves in swap the binary that ran
// before it; previous still holds the one before that.
func TestARollbackAfterACutUpgradeReturnsToTheBinaryTheUpgradeReplaced(t *testing.T) {
	r := newUpgradeRig(t)
	write(t, previousPath(), "v-older", 0o755)
	write(t, swapPath(), "v-old", 0o755)
	write(t, r.binary, "v-new", 0o755)
	r.startNode()
	if err := r.rollback("v-old", time.Second); err != nil || r.status() != UpgradeOK {
		t.Fatalf("the rollback: %v, status %q", err, r.status())
	}
	if got, previous := r.file(r.binary), r.file(previousPath()); got != "v-old" || previous != "v-new" {
		t.Fatalf("after the rollback the binary is %q and the previous one %q, want v-old and v-new", got, previous)
	}
	if _, err := os.Lstat(swapPath()); !os.IsNotExist(err) {
		t.Fatalf("the swap stays: %v", err)
	}
}

// The binary a cut run left in swap is what upgrade --rollback returns to; an upgrade after the cut run keeps it.
func TestAnUpgradeAfterACutUpgradeKeepsTheBinaryToRollBackTo(t *testing.T) {
	r := newUpgradeRig(t)
	write(t, previousPath(), "v-older", 0o755)
	write(t, swapPath(), "v-old", 0o755)
	write(t, r.binary, "v-new", 0o755)
	r.startNode()
	if err := r.run.upgrade(r.candidate("sick"), 300*time.Millisecond); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("the upgrade ended with %v, want rolled back", err)
	}
	if got, previous := r.file(r.binary), r.file(previousPath()); got != "v-new" || previous != "v-old" {
		t.Fatalf("after the upgrade the binary is %q and the previous one %q, want v-new and v-old", got, previous)
	}
	if source, err := rollbackSource(); err != nil || source != previousPath() {
		t.Fatalf("the rollback would install %q (%v), not %s", source, err, previousPath())
	}
}

// Rollback chose swap and named its version before it waited for the lock; a run that held the lock took swap away.
func TestARollbackWhoseSourceAnotherRunTookChangesNothing(t *testing.T) {
	r := newUpgradeRig(t)
	write(t, previousPath(), "v-new", 0o755)
	r.run.status = UpgradeStatus{Action: "rollback", Status: UpgradeRunning, To: "v-old"}
	if err := r.run.rollback(swapPath(), time.Second); !errors.Is(err, ErrRolledBack) || !strings.Contains(r.run.status.Detail, "nothing was changed") {
		t.Fatalf("the rollback ended with %v, %+v", err, r.run.status)
	}
	if got, previous := r.file(r.binary), r.file(previousPath()); got != "v-old" || previous != "v-new" {
		t.Fatalf("the binary is %q and the previous one %q, want v-old and v-new untouched", got, previous)
	}
}

// A run cut before it installed its binary, or after it put it back, leaves in swap the binary that is installed.
func TestASwapThatHoldsTheInstalledBinaryIsNotRolledBackTo(t *testing.T) {
	newUpgradeRig(t) // installs v-old
	write(t, previousPath(), "v-older", 0o755)
	write(t, swapPath(), "v-old", 0o755)
	if source, err := rollbackSource(); err != nil || source != previousPath() {
		t.Fatalf("the rollback would install %q (%v), not %s", source, err, previousPath())
	}
}
