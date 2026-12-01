package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/shortcode"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	installedBinary = "/usr/local/bin/device-access"
	// legacyBinary is where the node of 16b7710 (the Python CLI's v3) installed itself; a join or an uninstall of this
	// binary removes it, so that an old install leaves nothing behind.
	legacyBinary    = "/usr/local/bin/device-access-node"
	configDir       = "/etc/device-access"
	envFile         = configDir + "/node.env"
	unitName        = "device-access-node.service"
	unitFile        = "/etc/systemd/system/" + unitName
	installStateDir = "/var/lib/device-access"
	installDirect   = "127.0.0.1:7701"
	joinWaitLimit   = 15 * time.Second
	// The production intervals of the board (CONTRACT.md, "Board"): the owner record every 5 minutes, the node's own
	// record and the owner's re-announced every hour.
	installOwnerRecordEveryS = 300
	installReannounceEveryS  = 3600
)

// unitText has no network-online dependency: the node retries the gateways and relays by itself, so it starts at
// boot without waiting for the network. StartLimitIntervalSec=0: by default systemd stops restarting a unit after 5 starts in
// 10 s, and the device would stay unreachable until someone logs in.
const unitText = `[Unit]
Description=agent-device-access node: the agent's hand on this device
StartLimitIntervalSec=0

[Service]
EnvironmentFile=` + envFile + `
ExecStart=` + installedBinary + ` run
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
`

// envText is node.env. It holds no secret: the invite seed stays out of it, since the invite is used up at join.
func envText(invite wire.Invite) string {
	lines := []string{
		"NODE_NAME=" + invite.Name,
		"OWNER_KEY=" + invite.OwnerKey,
		"PKARR_GATEWAYS=" + strings.Join(invite.Gateways, ","),
		"NOSTR_RELAYS=" + strings.Join(invite.Relays, ","),
		"NODE_STATE_DIR=" + installStateDir,
		"DIRECT_ADDR=" + installDirect,
		"ALLOWED_KINDS=" + strings.Join(invite.Kinds, ","),
		fmt.Sprintf("OWNER_RECORD_EVERY_S=%d", installOwnerRecordEveryS),
		fmt.Sprintf("REANNOUNCE_EVERY_S=%d", installReannounceEveryS),
	}
	return strings.Join(lines, "\n") + "\n"
}

// requireRootOnSystemd: the install writes a system unit, so that the node starts at boot with nobody logged in.
func requireRootOnSystemd() error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("install needs Linux with systemd; this is %s", runtime.GOOS)
	}
	if info, err := os.Stat("/run/systemd/system"); err != nil || !info.IsDir() {
		return errors.New("install needs Linux with systemd; systemd is not running here (/run/systemd/system is missing)")
	}
	if os.Geteuid() != 0 {
		return errors.New("install must run as root: put sudo in front")
	}
	return nil
}

// Join installs or re-installs the node from an invite: the long invite, or a short code whose record is read through
// codeGateways, given as the argument or on stdin when it is "-". It publishes the enrollment record first, so that
// nothing is installed when the gateways cannot be reached. A second join replaces the config and the binary and
// keeps the state directory, so the node key and the answers given stay; an owner record the invite's owner key does
// not check goes.
func Join(inviteArg string, codeGateways []string) error {
	if err := requireRootOnSystemd(); err != nil {
		return err
	}
	text, err := inviteText(inviteArg)
	if err != nil {
		return err
	}
	ctx := context.Background()
	invite, clk, board, err := readInvite(ctx, text, codeGateways)
	if err != nil {
		return err
	}
	enrolled, err := enrollAndConfigure(ctx, installed, invite, clk, board)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(unitFile, []byte(unitText), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", unitFile, err)
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", unitName}, {"restart", unitName}} {
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	health, err := waitForHealth(installDirect, invite.Name)
	if err != nil {
		return err
	}
	nodeKey, err := joinedNodeKey(installStateDir, health)
	if err != nil {
		return err
	}
	// Only now that the new unit runs the new binary: a join that failed earlier leaves the old unit's binary in place.
	if err := os.Remove(legacyBinary); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove the binary of an earlier install, %s: %w", legacyBinary, err)
	}
	fmt.Printf("device-access %s joined as %s for the owner key %s; node key %s; service %s enabled and running\n", Version, invite.Name, invite.OwnerKey, nodeKey, unitName)
	fmt.Printf("enrollment record published: %s; the owner's add, while it waits, enrolls this device itself; if add stopped waiting, the owner runs: device-access enroll %s\n",
		enrolled, invite.Name)
	if !health.LinkUp {
		fmt.Printf("no relay holds the node's subscription yet; the node keeps trying: journalctl -u %s -f\n", unitName)
	} else {
		fmt.Println("channel up: a relay holds the node's subscription")
	}
	return nil
}

// installPaths are where join writes the state, the binary and node.env: the installed ones, or a temporary directory
// in a test.
type installPaths struct {
	stateDir, binary, configDir, envFile string
}

var installed = installPaths{stateDir: installStateDir, binary: installedBinary, configDir: configDir, envFile: envFile}

// enrollAndConfigure is join from the node key to node.env: it loads or creates the node key, publishes the enrollment
// record (nothing is installed when no gateway takes it), copies the binary, writes node.env, and only then removes an
// owner record of another owner key: a join that fails before node.env names the new owner leaves the running install
// with its owner's revocations. It returns the gateways' answers to the enrollment record.
func enrollAndConfigure(ctx context.Context, paths installPaths, invite wire.Invite, clk *clock.Clock, board *pkarr.Client) (string, error) {
	ownerKey, err := wire.PublicKey(invite.OwnerKey)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(paths.stateDir, 0o700); err != nil {
		return "", err
	}
	priv, err := loadOrCreateKey(paths.stateDir)
	if err != nil {
		return "", fmt.Errorf("node key: %w", err)
	}
	if err := checkDeviceRecordFits(priv, invite.Relays); err != nil {
		return "", err
	}
	enrolled, err := publishEnrollment(ctx, board, clk, invite, priv.Public().(ed25519.PublicKey))
	if err != nil {
		return "", err
	}
	if err := installBinary(paths.binary); err != nil {
		return "", fmt.Errorf("copy the binary to %s: %w", paths.binary, err)
	}
	if err := os.MkdirAll(paths.configDir, 0o700); err != nil {
		return "", err
	}
	if err := atomicfile.Write(paths.envFile, []byte(envText(invite)), 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", paths.envFile, err)
	}
	// A restart between the write above and this removal finds a record OWNER_KEY does not check and stops loud
	// (CONTRACT.md, "State on disk" 5); running join again removes it.
	forgotten, err := forgetOwnerRecordOfAnotherOwner(paths.stateDir, ownerKey)
	if err != nil {
		return "", fmt.Errorf("check %s/%s: %w", paths.stateDir, ownerRecordFile, err)
	}
	if forgotten {
		fmt.Printf("removed %s/%s: an owner record of another owner key\n", paths.stateDir, ownerRecordFile)
	}
	return enrolled, nil
}

// readInvite opens the invite, given as text or read under a short code, and checks its expiry against the time of
// the gateways' Date headers.
func readInvite(ctx context.Context, text string, codeGateways []string) (wire.Invite, *clock.Clock, *pkarr.Client, error) {
	clk := clock.New()
	blob := text
	if shortcode.IsCode(text) {
		lookup := &pkarr.Client{Gateways: codeGateways, HTTP: pkarr.HTTPClient(), Observe: clk.Observe}
		var err error
		if blob, err = inviteUnderCode(ctx, text, lookup); err != nil {
			return wire.Invite{}, nil, nil, err
		}
	}
	invite, err := wire.OpenInvite(blob)
	if err != nil {
		return invite, nil, nil, err
	}
	board := &pkarr.Client{Gateways: invite.Gateways, HTTP: pkarr.HTTPClient(), Observe: clk.Observe}
	board.Ping(ctx)
	if !clk.Settled() {
		fmt.Println("the gateways' Date headers do not agree, or a gateway did not answer: the invite's expiry is checked against the local clock (enroll checks it again on the owner's Mac)")
	}
	if err := checkInviteExpiry(invite, clk.Now()); err != nil {
		return invite, nil, nil, err
	}
	return invite, clk, board, nil
}

// inviteUnderCode reads the short-invite record under the code's key (CONTRACT.md, "Short code") and decrypts the
// invite in it.
func inviteUnderCode(ctx context.Context, text string, gateways *pkarr.Client) (string, error) {
	code, err := shortcode.Parse(text)
	if err != nil {
		return "", err
	}
	pub := code.RecordKey().Public().(ed25519.PublicKey)
	packet, results := gateways.GetNewest(ctx, pub)
	if packet == nil {
		for _, result := range results {
			if result.Err == nil && result.Status < 500 {
				return "", fmt.Errorf("no gateway serves a record under the code %s (%s): check the code against the one add printed; a code works until the device joined or its invite expired (24 h after add), and its record may leave the board 2 hours after add stopped waiting",
					code, pkarr.ResultsText(results))
			}
		}
		return "", fmt.Errorf("no gateway answered (%s); check the network (the device needs outbound TCP 443) and run the line again", pkarr.ResultsText(results))
	}
	sealed, err := records.ParseShortInvite(pub, *packet)
	if err != nil {
		return "", fmt.Errorf("the record under the code %s is not a short-invite record of contract v3: %w", code, err)
	}
	if sealed == nil {
		return "", fmt.Errorf("the code %s is used up: its record is empty (add empties it once the device joined, or when it makes a new code for the device); ask the owner for a new one (device-access add)", code)
	}
	blob, err := code.Open(sealed)
	if err != nil {
		return "", fmt.Errorf("the record under the code %s: %w", code, err)
	}
	fmt.Printf("read the invite under the code %s (%s)\n", code, pkarr.ResultsText(results))
	return blob, nil
}

// maxInviteBytes caps what join reads of an invite or a code from stdin.
const maxInviteBytes = 64 << 10

// inviteText is the invite given as the argument, or read from stdin when the argument is "-": the install line pipes
// it in with the shell's printf, so that the invite key never stands in a process's arguments (readable by every
// local user in /proc/<pid>/cmdline) or in sudo's log.
func inviteText(arg string) (string, error) {
	if arg != "-" {
		return strings.TrimSpace(arg), nil
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxInviteBytes))
	if err != nil {
		return "", fmt.Errorf("read the invite from stdin: %w", err)
	}
	return strings.TrimSpace(string(raw)), nil
}

// publishEnrollment writes the enrollment record under the invite key through every gateway; one 2xx is enough.
func publishEnrollment(ctx context.Context, board *pkarr.Client, clk *clock.Clock, invite wire.Invite, nodeKey ed25519.PublicKey) (string, error) {
	key := inviteKey(invite)
	keyPub := key.Public().(ed25519.PublicKey)
	v, err := pkarr.BuildRecord(keyPub, records.EnrollmentEntries(invite.Name, nodeKey))
	if err != nil {
		return "", err
	}
	packet, err := pkarr.Sign(key, uint64(clk.Now().UnixMicro()), v)
	if err != nil {
		return "", err
	}
	results := board.PutAll(ctx, keyPub, packet)
	if !pkarr.AnyOK(results) {
		return "", fmt.Errorf("no gateway took the enrollment record (%s); nothing was installed; check the network and run the line again", pkarr.ResultsText(results))
	}
	return pkarr.ResultsText(results), nil
}

// checkDeviceRecordFits: the device record must fit one Pkarr packet with the invite's relays.
func checkDeviceRecordFits(priv ed25519.PrivateKey, relays []string) error {
	transport, err := keys.Derive(priv.Seed())
	if err != nil {
		return err
	}
	if _, err := pkarr.BuildRecord(priv.Public().(ed25519.PublicKey), records.DeviceEntries(transport, relays, Version)); err != nil {
		return fmt.Errorf("the invite names too many relays for one board record: %w", err)
	}
	return nil
}

// Uninstall removes the service, the binary and the config; purge also removes the state directory and the key.
func Uninstall(purge bool) error {
	if err := requireRootOnSystemd(); err != nil {
		return err
	}
	if _, err := os.Stat(unitFile); err == nil {
		if err := systemctl("disable", "--now", unitName); err != nil {
			return err
		}
		if err := os.Remove(unitFile); err != nil {
			return err
		}
		if err := systemctl("daemon-reload"); err != nil {
			return err
		}
	}
	removed := []string{unitFile, configDir, installedBinary}
	if err := os.RemoveAll(configDir); err != nil {
		return err
	}
	// The .tmp files are what a join cut by a crash leaves next to the binary and the unit (atomicfile.Write).
	for _, path := range []string{installedBinary, installedBinary + ".tmp", unitFile + ".tmp", legacyBinary, legacyBinary + ".tmp"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if purge {
		if err := os.RemoveAll(installStateDir); err != nil {
			return err
		}
		removed = append(removed, installStateDir)
	}
	fmt.Printf("device-access uninstalled; these paths are gone now: %s\n", strings.Join(removed, ", "))
	if !purge {
		fmt.Printf("kept %s (node key, answers, journal); remove it with: device-access uninstall --purge\n", installStateDir)
	}
	return nil
}

// installBinary copies the running executable to target, unless it already runs from there.
func installBinary(target string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if self == target {
		return nil
	}
	source, err := os.Open(self)
	if err != nil {
		return err
	}
	defer source.Close()
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	data, err := io.ReadAll(source)
	if err != nil {
		return err
	}
	return atomicfile.Write(target, data, 0o755)
}

func systemctl(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

type healthReply struct {
	Name    string          `json:"name"`
	NodeKey string          `json:"node_key"`
	LinkUp  bool            `json:"link_up"`
	Relays  map[string]bool `json:"relays"` // whether each relay holds the subscription
}

// waitForHealth waits until the new process answers on the direct port with the invited name, and gives the
// channel the rest of the wait to come up.
func waitForHealth(addr, name string) (healthReply, error) {
	client := wire.NoRedirectHTTP(time.Second)
	var last healthReply
	answered := false
	for deadline := time.Now().Add(joinWaitLimit); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		resp, err := client.Get("http://" + addr + "/health")
		if err != nil {
			continue
		}
		var reply healthReply
		decodeErr := json.NewDecoder(resp.Body).Decode(&reply)
		resp.Body.Close()
		if decodeErr != nil || reply.Name != name {
			continue
		}
		last, answered = reply, true
		if reply.LinkUp {
			return reply, nil
		}
	}
	if !answered {
		return last, fmt.Errorf("the service did not answer on %s within %s; see: journalctl -u %s -n 50", addr, joinWaitLimit, unitName)
	}
	return last, nil
}

// joinedNodeKey is the public key of the seed in stateDir/node-key.txt: what join prints for the owner to compare
// with `device-access devices`. Whatever listens on the direct port only confirms it: a process that reports another
// key holds the port instead of the node.
func joinedNodeKey(stateDir string, health healthReply) (string, error) {
	priv, err := readNodeKey(filepath.Join(stateDir, nodeKeyFile))
	if err != nil {
		return "", err
	}
	nodeKey := wire.B64(priv.Public().(ed25519.PublicKey))
	if health.NodeKey != nodeKey {
		return "", fmt.Errorf("the process answering on %s reports node key %s, but %s/%s holds %s: another program holds the port; see: journalctl -u %s -n 50",
			installDirect, health.NodeKey, stateDir, nodeKeyFile, nodeKey, unitName)
	}
	return nodeKey, nil
}
