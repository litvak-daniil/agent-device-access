package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/shortcode"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// Per OS: paths_<os>.go says where an install goes, service_<os>.go drives the service manager.

const (
	installDirect            = "127.0.0.1:7701"
	installOwnerRecordEveryS = 300
	installReannounceEveryS  = 3600
)

var joinWaitLimit = 15 * time.Second

type installPaths struct {
	binary          string
	configDir       string
	envFile         string
	stateDir        string // NODE_STATE_DIR
	earlier         string
	removed, purged []string
	// owned is what an upgrade snapshots and a restore puts back.
	owned []string
}

// Beside the state directory, never inside it: a restore replaces the state directory, and these must outlive it.
func (p installPaths) prevDir() string    { return p.stateDir + ".prev" }
func (p installPaths) swapDir() string    { return p.stateDir + ".swap" }
func (p installPaths) upgradeDir() string { return p.stateDir + ".upgrade" }

func upgradeDirs(stateDir string) []string {
	p := installPaths{stateDir: stateDir}
	return []string{p.prevDir(), p.swapDir(), p.upgradeDir()}
}

// node.env holds no secret: the invite seed is used up at join.
func envText(invite wire.Invite) string {
	lines := []string{
		"NODE_NAME=" + invite.Name,
		"OWNER_KEY=" + invite.OwnerKey,
		"PKARR_GATEWAYS=" + strings.Join(invite.Gateways, ","),
		"NOSTR_RELAYS=" + strings.Join(invite.Relays, ","),
		"NODE_STATE_DIR=" + installed.stateDir,
		"DIRECT_ADDR=" + installDirect,
		"ALLOWED_KINDS=" + strings.Join(invite.Kinds, ","),
		fmt.Sprintf("OWNER_RECORD_EVERY_S=%d", installOwnerRecordEveryS),
		fmt.Sprintf("REANNOUNCE_EVERY_S=%d", installReannounceEveryS),
	}
	return strings.Join(lines, "\n") + "\n"
}

// Join installs or re-installs the node; the enrollment record goes first, so nothing installs without the gateways.
func Join(inviteArg string, codeGateways []string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	text, err := inviteText(inviteArg, os.Stdin)
	if err != nil {
		return err
	}
	ctx := context.Background()
	invite, clk, board, err := readInvite(ctx, text, codeGateways)
	if err != nil {
		return err
	}
	enrolled, err := enrollAndConfigure(ctx, installed, invite, clk, board, replaceBinary)
	if err != nil {
		return err
	}
	if err := startService(); err != nil {
		return err
	}
	health, err := waitForHealth(installDirect, invite.Name)
	if err != nil {
		return err
	}
	nodeKey, err := joinedNodeKey(installed.stateDir, health)
	if err != nil {
		return err
	}
	// Only now that the new service runs the new binary: a join that failed earlier leaves the old binary in place.
	if installed.earlier != "" {
		if err := os.Remove(installed.earlier); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove the binary of an earlier install, %s: %w", installed.earlier, err)
		}
	}
	fmt.Printf("device-access %s joined as %s for the owner key %s; node key %s; service %s enabled and running\n", Version, invite.Name, invite.OwnerKey, nodeKey, serviceName)
	fmt.Printf("enrollment record published: %s; the owner's add, while it waits, enrolls this device itself; if add stopped waiting, the owner runs: device-access enroll %s\n",
		enrolled, invite.Name)
	if !health.LinkUp {
		fmt.Printf("no relay holds the node's subscription yet; the node keeps trying: %s\n", logFollow)
	} else {
		fmt.Println("channel up: a relay holds the node's subscription")
	}
	return nil
}

// Another owner's record goes only after node.env names the new owner, so a failed join keeps its revocations.
func enrollAndConfigure(ctx context.Context, paths installPaths, invite wire.Invite, clk *clock.Clock, board *pkarr.Client, replace func(staged, target string) error) (string, error) {
	ownerKey, err := wire.PublicKey(invite.OwnerKey)
	if err != nil {
		return "", err
	}
	if err := privateDir(paths.stateDir); err != nil {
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
	if err := installBinary(paths.binary, replace); err != nil {
		return "", fmt.Errorf("install the binary as %s: %w", paths.binary, err)
	}
	if err := privateDir(paths.configDir); err != nil {
		return "", err
	}
	if err := atomicfile.Write(paths.envFile, []byte(envText(invite)), 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", paths.envFile, err)
	}
	// A restart before this removal finds a record OWNER_KEY does not check and stops loud; running join again removes it.
	forgotten, err := forgetOwnerRecordOfAnotherOwner(paths.stateDir, ownerKey)
	if err != nil {
		return "", fmt.Errorf("check %s/%s: %w", paths.stateDir, ownerRecordFile, err)
	}
	if forgotten {
		fmt.Printf("removed %s/%s: an owner record of another owner key\n", paths.stateDir, ownerRecordFile)
	}
	return enrolled, nil
}

// The expiry is checked against the gateways' Date headers, not the local clock.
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

const maxInviteBytes = 64 << 10

// Read from stdin, so that the invite key never stands in a process's arguments (/proc/<pid>/cmdline) or sudo's log.
func inviteText(arg string, stdin io.Reader) (string, error) {
	if arg != "-" {
		return trimPasted(arg), nil
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, maxInviteBytes))
	if err != nil {
		return "", fmt.Errorf("read the invite from stdin: %w", err)
	}
	return trimPasted(string(raw)), nil
}

// Windows PowerShell 5.1 can put a byte order mark (U+FEFF) before what it pipes, and CRLF after it.
func trimPasted(text string) string {
	return strings.TrimFunc(text, func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
}

func publishEnrollment(ctx context.Context, board *pkarr.Client, clk *clock.Clock, invite wire.Invite, nodeKey ed25519.PublicKey) (string, error) {
	key, err := wire.Seed(invite.InviteSeed)
	if err != nil {
		return "", fmt.Errorf("the invite's seed: %w", err)
	}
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

// Uninstall keeps the state directory with the node key unless purge.
func Uninstall(purge bool) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	removed, err := removeService()
	if err != nil {
		return err
	}
	paths := installed.removed
	if purge {
		paths = append(slices.Clone(paths), installed.purged...)
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			return err
		}
		removed = append(removed, path)
	}
	if len(removed) == 0 {
		fmt.Println("device-access was not installed here: nothing to remove")
	} else {
		fmt.Printf("device-access uninstalled; gone now: %s\n", strings.Join(removed, ", "))
	}
	if !purge {
		fmt.Printf("kept %s (node key, answers, journal); remove it with: device-access uninstall --purge\n", strings.Join(installed.purged, ", "))
	}
	return nil
}

// Copies to <target>.new first, so that a failed copy touches nothing installed.
func installBinary(target string, replace func(staged, target string) error) error {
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
	data, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	staged := target + ".new"
	if err := atomicfile.Write(staged, data, 0o755); err != nil {
		return err
	}
	if err := replace(staged, target); err != nil {
		_ = os.Remove(staged)
		return err
	}
	return nil
}

// Windows cannot overwrite a running binary: it moves aside to .old and comes back if the swap fails.
func replaceMovingAside(staged, target string) error {
	old := target + ".old"
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s, which an earlier join moved aside: %w", old, err)
	}
	moved := true
	if err := os.Rename(target, old); errors.Is(err, os.ErrNotExist) {
		moved = false // a first install
	} else if err != nil {
		return fmt.Errorf("move the installed binary aside to %s: %w", old, err)
	}
	if err := os.Rename(staged, target); err != nil {
		err = fmt.Errorf("move %s to %s: %w", staged, target, err)
		if moved {
			if backErr := os.Rename(old, target); backErr != nil {
				err = errors.Join(err, fmt.Errorf("and %s could not be moved back: %w", old, backErr))
			}
		}
		return err
	}
	return nil
}

type healthReply struct {
	Name    string          `json:"name"`
	NodeKey string          `json:"node_key"`
	LinkUp  bool            `json:"link_up"`
	Relays  map[string]bool `json:"relays"`
}

func waitForHealth(addr, name string) (healthReply, error) {
	client := wire.NoRedirectHTTP(time.Second)
	var last healthReply
	answered := false
	var lastErr error
	for deadline := time.Now().Add(joinWaitLimit); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		resp, err := client.Get("http://" + addr + "/health")
		if err != nil {
			lastErr = err
			continue
		}
		var reply healthReply
		decodeErr := json.NewDecoder(resp.Body).Decode(&reply)
		resp.Body.Close()
		if decodeErr != nil {
			lastErr = fmt.Errorf("the answer is not a health reply: %w", decodeErr)
			continue
		}
		if reply.Name != name {
			lastErr = fmt.Errorf("the port answers as %q, not %q", reply.Name, name)
			continue
		}
		last, answered = reply, true
		if reply.LinkUp {
			return reply, nil
		}
	}
	if !answered {
		return last, fmt.Errorf("the service did not answer on %s within %s (the last attempt: %v); see: %s", addr, joinWaitLimit, lastErr, logTail)
	}
	return last, nil
}

// Read from node-key.txt; the health answer only confirms it, since another process may hold the port.
func joinedNodeKey(stateDir string, health healthReply) (string, error) {
	priv, err := readNodeKey(filepath.Join(stateDir, nodeKeyFile))
	if err != nil {
		return "", err
	}
	nodeKey := wire.B64(priv.Public().(ed25519.PublicKey))
	if health.NodeKey != nodeKey {
		return "", fmt.Errorf("the process answering on %s reports node key %s, but %s holds %s: another program holds the port; see: %s",
			installDirect, health.NodeKey, filepath.Join(stateDir, nodeKeyFile), nodeKey, logTail)
	}
	return nodeKey, nil
}
