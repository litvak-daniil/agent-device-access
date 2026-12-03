package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/litvak-daniil/agent-device-access/hub"
	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// Per OS: paths_<os>.go says where an install goes, service_<os>.go drives the service manager.

// joinWaitLimit is a variable so that a test does not wait it out.
var joinWaitLimit = 20 * time.Second

type installPaths struct {
	binary          string
	stateDir        string
	removed, purged []string
	// owned is what an upgrade snapshots and a restore puts back.
	owned []string
}

// Beside the state directory, never inside it: a restore replaces the state directory, and these must outlive it.
func (p installPaths) prevDir() string    { return p.stateDir + ".prev" }
func (p installPaths) swapDir() string    { return p.stateDir + ".swap" }
func (p installPaths) upgradeDir() string { return p.stateDir + ".upgrade" }

// uninstalled is what uninstall removes. A snapshot keeps owned[i] as <snapshot>/<i>: the state's copy holds login.json.
func (p installPaths) uninstalled(purge bool) []string {
	state := strconv.Itoa(slices.Index(p.owned, p.stateDir))
	paths := append(slices.Clone(p.removed), filepath.Join(p.prevDir(), state, loginFile), filepath.Join(p.swapDir(), state, loginFile))
	if purge {
		paths = append(paths, p.purged...)
	}
	return paths
}

func upgradeDirs(stateDir string) []string {
	p := installPaths{stateDir: stateDir}
	return []string{p.prevDir(), p.swapDir(), p.upgradeDir()}
}

type JoinOptions struct {
	Dir        string
	NoService  bool
	HealthAddr string
}

// serviceDir is a state directory the unit, the plist and the service's command line take without quoting.
var serviceDir = regexp.MustCompile(`^[A-Za-z0-9/._:\\-]+$`)

// Join installs the node with the invite on stdin; print shows one line. Without a service it writes only into
// opts.Dir, so it needs no root: whoever may write there runs the node with device-access run.
func Join(stdin io.Reader, print func(string), opts JoinOptions) error {
	if !opts.NoService {
		if err := requireAdmin(); err != nil {
			return err
		}
		if err := requireServiceManager(); err != nil {
			return err
		}
		if err := requireRootOnly(installed.binary); err != nil {
			return err
		}
	}
	text, err := inviteText(stdin)
	if err != nil {
		return err
	}
	return join(context.Background(), text, print, opts)
}

// join writes nothing but the node key before the hub took the join.
func join(ctx context.Context, text string, print func(string), opts JoinOptions) error {
	invite, err := wire.OpenInvite(text, time.Now())
	if err != nil {
		return err
	}
	if err := checkHealthAddr(opts.HealthAddr); err != nil {
		return err
	}
	dir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return err
	}
	if !opts.NoService && !serviceDir.MatchString(dir) {
		return fmt.Errorf("the directory %q has a character the service definition cannot hold: use letters, digits and / . _ : - \\", dir)
	}
	if err := privateDir(dir); err != nil {
		return err
	}
	priv, err := loadOrCreateKey(dir)
	if err != nil {
		return fmt.Errorf("the node key: %w", err)
	}
	nodeKey := publicKeyText(priv)
	device, err := joinHub(ctx, invite, nodeKey)
	if err != nil {
		return err
	}
	cfg := Config{Name: invite.Name, OwnerKey: invite.OwnerKey, Hub: invite.Hub, HubKey: invite.HubKey, Kinds: invite.Kinds,
		HealthAddr: opts.HealthAddr}
	if err := writeJSONFile(filepath.Join(dir, configFile), cfg); err != nil {
		return err
	}
	if err := writeJSONFile(filepath.Join(dir, loginFile), login{Email: device.Email, Password: device.Password}); err != nil {
		return err
	}
	print(fmt.Sprintf("device-access %s joined %s as %s for the owner key %s; node key %s; kinds %s; state in %s",
		Version, invite.Hub, invite.Name, invite.OwnerKey, nodeKey, strings.Join(invite.Kinds, ","), dir))
	if opts.NoService {
		print("no service installed; start the node with: device-access run --dir " + dir)
		return nil
	}
	if err := installBinary(installed.binary, replaceBinary); err != nil {
		return fmt.Errorf("install the binary as %s: %w", installed.binary, err)
	}
	if err := startService(dir); err != nil {
		return err
	}
	if err := waitForHealth(opts.HealthAddr, invite.Name, nodeKey); err != nil {
		return err
	}
	print(fmt.Sprintf("service %s enabled and running; its channel to the hub is up", serviceName))
	return nil
}

const maxInviteBytes = 64 << 10

// The invite comes on stdin, so that its token never stands in a process's arguments (/proc/<pid>/cmdline) or sudo's
// log.
func inviteText(stdin io.Reader) (string, error) {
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

type joinReply struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

// joinHub trades the invite's one-time token for the device's login.
func joinHub(ctx context.Context, invite wire.Invite, nodeKey string) (joinReply, error) {
	client := hub.New(hub.Link{URL: invite.Hub, Key: invite.HubKey})
	var reply joinReply
	body := map[string]string{"token": invite.Token, "node_key": nodeKey}
	if err := client.Function(ctx, "", http.MethodPost, "/join", body, &reply); err != nil {
		return reply, fmt.Errorf("POST /join: %w; nothing was installed", err)
	}
	if reply.Name != invite.Name || reply.Email == "" || reply.Password == "" {
		return reply, fmt.Errorf("POST /join answered for the device %q without an email or a password, not for %q; nothing was installed",
			reply.Name, invite.Name)
	}
	return reply, nil
}

// Uninstall keeps the state directory with the node key unless purge.
func Uninstall(purge bool, print func(string)) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	removed, err := removeService()
	if err != nil {
		return err
	}
	for _, path := range installed.uninstalled(purge) {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			return err
		}
		removed = append(removed, path)
	}
	if len(removed) == 0 {
		print("device-access was not installed here: nothing to remove")
	} else {
		print("device-access uninstalled; gone now: " + strings.Join(removed, ", "))
	}
	if !purge {
		print(fmt.Sprintf("kept %s (node key, answers, journal); remove it with: device-access uninstall --purge", installed.stateDir))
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

// waitForHealth waits for /health with this node's name and key and hub_up.
func waitForHealth(addr, name, nodeKey string) error {
	var last error
	for deadline := time.Now().Add(joinWaitLimit); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		health, err := readHealth(addr)
		switch {
		case err != nil:
			last = err
		case health.Name != name || health.NodeKey != nodeKey:
			last = fmt.Errorf("%s answers as %q with node key %s: another program holds the address", addr, health.Name, health.NodeKey)
		case !health.HubUp:
			last = errors.New("the node runs, but its channel to the hub is not joined yet")
		default:
			return nil
		}
	}
	return fmt.Errorf("the node is not healthy within %v (the last attempt: %v); see: %s", joinWaitLimit, last, logTail)
}

var healthClient = &http.Client{
	Timeout:       5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func readHealth(addr string) (healthReply, error) {
	var reply healthReply
	resp, err := healthClient.Get("http://" + addr + "/health")
	if err != nil {
		return reply, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return reply, fmt.Errorf("GET /health answered %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&reply); err != nil {
		return reply, fmt.Errorf("the answer to GET /health is not a health reply: %w", err)
	}
	return reply, nil
}
