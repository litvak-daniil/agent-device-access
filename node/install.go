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

// The install of the node as a service: join, check (check.go) and uninstall, the same steps on every OS. What differs
// per OS is in two files each: paths_<os>.go, where everything goes and what the service is called, and
// service_<os>.go, the service manager: systemd on Linux, launchd on macOS, the service control manager on Windows.
// Each service_<os>.go declares:
//
//	requireAdmin()      root (Administrator on Windows) and the service manager, or the error that says what to do
//	replaceBinary(staged, target)  put the copy of the binary at staged in place of the installed one (Windows moves
//	                    the running binary aside first, and puts it back when the swap fails)
//	startService()      write the service's definition and (re)start it
//	serviceState()      whether the service runs, and the line check prints about it
//	removeService()     stop the service and delete its definition, for uninstall
//	runService(node)    run the node under the service manager (Windows speaks its protocol; elsewhere a plain call)
//	privateDir(dir)     make a directory only root (SYSTEM and the Administrators on Windows) can open
//	logTail, logFollow  the commands that show the node's log, which the errors name

const (
	installDirect = "127.0.0.1:7701"
	// The production intervals of the board (CONTRACT.md, "Board"): the owner record every 5 minutes, the node's own
	// record and the owner's re-announced every hour.
	installOwnerRecordEveryS = 300
	installReannounceEveryS  = 3600
)

// joinWaitLimit is how long join waits for the new service to answer on the direct port (a variable for the tests).
var joinWaitLimit = 15 * time.Second

// installPaths are where join writes the state, the binary and node.env, and what uninstall removes: the installed
// ones (paths_<os>.go), or a temporary directory in a test.
type installPaths struct {
	binary    string // the installed binary, which the service runs
	configDir string // holds envFile
	envFile   string // node.env
	stateDir  string // NODE_STATE_DIR: the node key, the answers, the journal
	// earlier is the binary of an earlier install that join removes once the new service answers; "" for none.
	earlier string
	// removed is what uninstall removes besides the service; purged what --purge removes too.
	removed, purged []string
	// owned is everything of an install, of this layout or an earlier one, that an upgrade snapshots and a restore
	// puts back (upgrade.go): the binaries, the service's definition when it is a file, node.env, the state.
	owned []string
}

// The directories upgrade.go keeps beside the state directory, never inside it: a restore replaces the state
// directory, and these must outlive it. --purge removes them with the state (upgradeDirs).
//
//	<state dir>.prev     the snapshot of the install before the last upgrade, which rollback puts back
//	<state dir>.swap     the snapshot of the running install that a rollback takes while it runs
//	<state dir>.upgrade  the upgrade's status.json, its log, its lock and the copy of the binary that supervises it
func (p installPaths) prevDir() string    { return p.stateDir + ".prev" }
func (p installPaths) swapDir() string    { return p.stateDir + ".swap" }
func (p installPaths) upgradeDir() string { return p.stateDir + ".upgrade" }

// upgradeDirs are those three directories of the state directory.
func upgradeDirs(stateDir string) []string {
	p := installPaths{stateDir: stateDir}
	return []string{p.prevDir(), p.swapDir(), p.upgradeDir()}
}

// envText is node.env. It holds no secret: the invite seed stays out of it, since the invite is used up at join.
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

// Join installs or re-installs the node from an invite: the long invite, or a short code whose record is read through
// codeGateways, given as the argument or on stdin when it is "-". It publishes the enrollment record first, so that
// nothing is installed when the gateways cannot be reached. A second join replaces the config and the binary and
// keeps the state directory, so the node key and the answers given stay; an owner record the invite's owner key does
// not check goes.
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

// enrollAndConfigure is join from the node key to node.env: it loads or creates the node key, publishes the enrollment
// record (nothing is installed when no gateway takes it), copies the binary beside its place and puts the copy in
// place with replace (so that a copy that fails leaves the installed binary where it was), writes node.env, and
// only then removes an owner record of another owner key: a join that fails before node.env names the new owner leaves
// the running install with its owner's revocations. It returns the gateways' answers to the enrollment record.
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

// trimPasted drops the whitespace and line ends around a pasted or piped invite or code, and a byte order mark
// (U+FEFF): Windows PowerShell 5.1 can put one before what it pipes into a program, and CRLF after it.
func trimPasted(text string) string {
	return strings.TrimFunc(text, func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
}

// publishEnrollment writes the enrollment record under the invite key through every gateway; one 2xx is enough.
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

// Uninstall removes the service, the binary and the config; purge also removes the state directory with the key. It
// names what it removed: the paths that were there.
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

// installBinary copies the running executable to <target>.new, whole and synced, and then replace puts that copy in
// place of target: a copy that fails (a full disk, a read error) has touched nothing installed. It does nothing when
// the executable runs from target already.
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

// replaceMovingAside puts the staged copy in place of target by moving target aside to <target>.old first, the way a
// running binary is replaced where a file cannot be (Windows). The copy was made whole before this (installBinary),
// and when the rename into place fails the .old goes back, so that the path the service runs never lacks a binary. An
// .old that a join before left behind goes first; it is still running only if that join never got to restart the
// service, and then this fails loud.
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
	Relays  map[string]bool `json:"relays"` // whether each relay holds the subscription
}

// waitForHealth waits until the new process answers on the direct port with the invited name, and gives the
// channel the rest of the wait to come up.
func waitForHealth(addr, name string) (healthReply, error) {
	client := wire.NoRedirectHTTP(time.Second)
	var last healthReply
	answered := false
	var lastErr error // why the last attempt did not take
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
		return "", fmt.Errorf("the process answering on %s reports node key %s, but %s holds %s: another program holds the port; see: %s",
			installDirect, health.NodeKey, filepath.Join(stateDir, nodeKeyFile), nodeKey, logTail)
	}
	return nodeKey, nil
}
