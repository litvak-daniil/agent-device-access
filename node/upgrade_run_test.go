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
	r.run.status = UpgradeStatus{Action: "rollback", Status: UpgradeRunning, To: "v-old"}
	if err := r.run.rollback(time.Second); err != nil || r.status() != UpgradeOK {
		t.Fatalf("the rollback: %v, status %q", err, r.status())
	}
	if got := r.file(r.binary); got != "v-old" {
		t.Fatalf("after the rollback the binary is %q", got)
	}
	r.run.status = UpgradeStatus{Action: "rollback", Status: UpgradeRunning, To: "v-new"}
	if err := r.run.rollback(time.Second); err != nil || r.status() != UpgradeOK {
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
