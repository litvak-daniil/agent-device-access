package node

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// upgradeRig is an install on temporary directories (testInstall) with a stand-in for the service manager: the real
// upgradeRun (upgrade, rollback, putBack, startAgain) runs against it, with the board on an in-process gateway.
//
// The stand-in node starts from the binary at installed.binary, or from the earlier layout's, and the binary's
// content says what it does: its first word is its version; "sick" starts, answers an order and serves the board
// a record of another version, so that it is never healthy. Each node that starts publishes its record on the board
// and appends one answer, "ran-<version>", to answers.jsonl, as a node that answers an order does.
type upgradeRig struct {
	t       *testing.T
	i       testInstall
	gateway *fakes.Gateway
	priv    ed25519.PrivateKey
	run     *upgradeRun
	stops   int
	// failStopFrom: the n-th stop and the ones after it fail; 0 never.
	failStopFrom int
	running      bool
	published    uint64
}

func newUpgradeRig(t *testing.T) *upgradeRig {
	t.Helper()
	rig := &upgradeRig{t: t, i: newTestInstall(t), gateway: fakes.NewGateway()}
	t.Cleanup(rig.gateway.Stop)
	rig.priv = ed25519.NewKeyFromSeed(goldenSeed(32))
	rig.i.layOutOld(t)
	write(t, rig.i.legacy, "v-old", 0o755)
	write(t, rig.i.unit, "ExecStart="+rig.i.legacy+" run\n", 0o644)
	write(t, filepath.Join(rig.i.state, nodeKeyFile), wire.B64(rig.priv.Seed()), 0o600)
	write(t, rig.i.env, "NODE_NAME=box\nPKARR_GATEWAYS="+rig.gateway.URL()+"\n", 0o600)

	previousInstalled, previousOps := installed, ops
	previousSettle, previousStable, previousProbe := upgradeSettle, upgradeStable, upgradeProbeEvery
	t.Cleanup(func() {
		installed, ops = previousInstalled, previousOps
		upgradeSettle, upgradeStable, upgradeProbeEvery = previousSettle, previousStable, previousProbe
	})
	installed = installPaths{binary: rig.i.binary, configDir: rig.i.config, envFile: rig.i.env, stateDir: rig.i.state, earlier: rig.i.legacy, owned: rig.i.owned()}
	upgradeSettle, upgradeStable, upgradeProbeEvery = 0, time.Millisecond, 10*time.Millisecond
	ops = deviceOps{
		stop: rig.stop, start: rig.start, restart: rig.restart, state: rig.state, health: rig.health, logTail: func() string { return "the node's log" },
	}
	mkdir(t, installed.upgradeDir(), 0o700)
	logFile, err := os.Create(filepath.Join(t.TempDir(), "upgrade.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logFile.Close() })
	rig.run = &upgradeRun{log: logFile, status: UpgradeStatus{Action: "upgrade", Status: UpgradeRunning}}
	rig.startNode() // the node of the install, running before the upgrade
	return rig
}

// binaryContent is the content of the binary the unit runs.
func (r *upgradeRig) binaryContent() string {
	for _, path := range []string{r.i.binary, r.i.legacy} {
		if content, err := os.ReadFile(path); err == nil {
			return string(content)
		}
	}
	return ""
}

// startNode is the node starting from the install as it is: it publishes its record and answers one order.
func (r *upgradeRig) startNode() {
	r.t.Helper()
	version, _, _ := strings.Cut(r.binaryContent(), " ")
	r.running = version != ""
	if !r.running {
		return
	}
	published := version
	if version == "sick" {
		published = "another-version"
	}
	transport, err := keys.Derive(r.priv.Seed())
	if err != nil {
		r.t.Fatal(err)
	}
	v, err := pkarr.BuildRecord(r.priv.Public().(ed25519.PublicKey), records.DeviceEntries(transport, []string{"wss://relay.example"}, published))
	if err != nil {
		r.t.Fatal(err)
	}
	r.published = max(r.published+1, uint64(time.Now().UnixMicro()))
	packet, err := pkarr.Sign(r.priv, r.published, v)
	if err != nil {
		r.t.Fatal(err)
	}
	client := &pkarr.Client{Gateways: []string{r.gateway.URL()}, HTTP: http.DefaultClient}
	if results := client.PutAll(context.Background(), r.priv.Public().(ed25519.PublicKey), packet); !pkarr.AnyOK(results) {
		r.t.Fatalf("the board took no record: %s", pkarr.ResultsText(results))
	}
	answers, err := os.OpenFile(filepath.Join(r.i.state, answersFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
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

func (r *upgradeRig) start() error {
	if err := os.WriteFile(r.i.unit, []byte("ExecStart="+r.i.binary+" run\n"), 0o644); err != nil {
		return err
	}
	return r.restart()
}

func (r *upgradeRig) restart() error { r.startNode(); return nil }

func (r *upgradeRig) state() (bool, string) { return r.running, fmt.Sprintf("running %v", r.running) }

func (r *upgradeRig) health() (healthReply, error) {
	if !r.running {
		return healthReply{}, errors.New("connection refused")
	}
	return healthReply{Name: "box", NodeKey: wire.B64(r.priv.Public().(ed25519.PublicKey)), LinkUp: true}, nil
}

// candidate is a binary of the given content to upgrade to; its content is the version the run waits for.
func (r *upgradeRig) candidate(content string) string {
	r.run.status.To = content
	path := filepath.Join(r.t.TempDir(), "candidate")
	write(r.t, path, content, 0o755)
	return path
}

func (r *upgradeRig) answers() string {
	raw, err := os.ReadFile(filepath.Join(r.i.state, answersFile))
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

// TestAnUpgradeThatDoesNotTakeKeepsTheAnswersOfTheNodeItTried: the new node runs in the health window and answers an
// order; it is not healthy, so the snapshot is put back, but not over the state: the answer stays, so that the order
// is not run again when its sender sends it again (it ran twice when putBack restored the state too).
func TestAnUpgradeThatDoesNotTakeKeepsTheAnswersOfTheNodeItTried(t *testing.T) {
	r := newUpgradeRig(t)
	err := r.run.upgrade(r.candidate("sick"), 300*time.Millisecond)
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("the upgrade ended with %v, want rolled back", err)
	}
	if got := r.file(r.i.legacy); got != "v-old" {
		t.Errorf("the earlier layout's binary is %q", got)
	}
	if _, err := os.Lstat(r.i.binary); !os.IsNotExist(err) {
		t.Errorf("the binary of this layout, which did not exist, is still there: %v", err)
	}
	if got := r.file(r.i.unit); got != "ExecStart="+r.i.legacy+" run\n" {
		t.Errorf("the unit is %q", got)
	}
	if got, want := r.answers(), "{\"order_id\":\"1\"}\n{\"order_id\":\"ran-v-old\"}\n{\"order_id\":\"ran-sick\"}\n{\"order_id\":\"ran-v-old\"}\n"; got != want {
		t.Errorf("the answers are\n%s\nwant (the answer of the sick node among them)\n%s", got, want)
	}
	if !r.running || r.status() != UpgradeRolledBack {
		t.Errorf("the node runs: %v, the status is %q", r.running, r.status())
	}
}

func (r *upgradeRig) status() string { return r.run.status.Status }

// TestAnUpgradeThatCannotStopTheServiceAfterTheTrialDoesNotTouchTheInstall: the service does not stop when the trial
// failed, so a node may still be writing the state: nothing is put back, the run says rollback-failed.
func TestAnUpgradeThatCannotStopTheServiceAfterTheTrialDoesNotTouchTheInstall(t *testing.T) {
	r := newUpgradeRig(t)
	r.failStopFrom = 2 // the first stop is the upgrade's own
	err := r.run.upgrade(r.candidate("sick"), 300*time.Millisecond)
	if !errors.Is(err, ErrRollbackFailed) || r.status() != UpgradeRollbackFailed {
		t.Fatalf("the upgrade ended with %v, status %q", err, r.status())
	}
	if got := r.file(r.i.binary); got != "sick" {
		t.Errorf("the install was put back over a service that did not stop: the binary is %q", got)
	}
	if got, want := r.answers(), "{\"order_id\":\"1\"}\n{\"order_id\":\"ran-v-old\"}\n{\"order_id\":\"ran-sick\"}\n"; got != want {
		t.Errorf("the answers are\n%s\nwant\n%s", got, want)
	}
}

// TestRollbackKeepsTheStateAndTheSecondOneReturns: an upgrade that took, a rollback and a second rollback, on the real
// supervisor code: each puts the other install back and keeps the state, so that every answer given stays.
func TestRollbackKeepsTheStateAndTheSecondOneReturns(t *testing.T) {
	r := newUpgradeRig(t)
	if err := r.run.upgrade(r.candidate("v-new"), time.Second); err != nil || r.status() != UpgradeOK {
		t.Fatalf("the upgrade: %v, status %q", err, r.status())
	}
	if got := r.file(r.i.binary); got != "v-new" {
		t.Fatalf("after the upgrade the binary is %q", got)
	}
	if _, err := os.Lstat(r.i.legacy); !os.IsNotExist(err) {
		t.Fatalf("after the upgrade the earlier layout's binary stays: %v", err)
	}
	r.run.status = UpgradeStatus{Action: "rollback", Status: UpgradeRunning, To: "v-old"}
	if err := r.run.rollback(time.Second); err != nil || r.status() != UpgradeOK {
		t.Fatalf("the rollback: %v, status %q", err, r.status())
	}
	if got := r.file(r.i.legacy); got != "v-old" {
		t.Fatalf("after the rollback the earlier layout's binary is %q", got)
	}
	if _, err := os.Lstat(r.i.binary); !os.IsNotExist(err) {
		t.Fatalf("after the rollback the binary of this layout stays: %v", err)
	}
	r.run.status = UpgradeStatus{Action: "rollback", Status: UpgradeRunning, To: "v-new"}
	if err := r.run.rollback(time.Second); err != nil || r.status() != UpgradeOK {
		t.Fatalf("the second rollback: %v, status %q", err, r.status())
	}
	if got := r.file(r.i.binary); got != "v-new" {
		t.Fatalf("after the second rollback the binary is %q", got)
	}
	want := "{\"order_id\":\"1\"}\n{\"order_id\":\"ran-v-old\"}\n{\"order_id\":\"ran-v-new\"}\n{\"order_id\":\"ran-v-old\"}\n{\"order_id\":\"ran-v-new\"}\n"
	if got := r.answers(); got != want {
		t.Fatalf("the answers are\n%s\nwant\n%s", got, want)
	}
	if _, err := os.Lstat(installed.swapDir()); !os.IsNotExist(err) {
		t.Fatalf("the swap stays: %v", err)
	}
}
