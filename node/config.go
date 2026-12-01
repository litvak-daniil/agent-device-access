package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
	"github.com/litvak-daniil/agent-device-access/wire"
)

type Config struct {
	Name         string
	OwnerKey     ed25519.PublicKey
	Gateways     []string // Pkarr HTTPS gateways: the board
	Relays       []string // Nostr relays: the channel
	StateDir     string
	DirectAddr   string
	AllowedKinds map[string]bool
	// OwnerRecordEvery is how often the owner's record is fetched; ReannounceEvery how often the node publishes its
	// own record and re-announces the owner's (CONTRACT.md, "Board").
	OwnerRecordEvery time.Duration
	ReannounceEvery  time.Duration
}

func loadConfig() (Config, error) {
	var missing []string
	get := func(name string) string {
		value := strings.TrimSpace(os.Getenv(name))
		if value == "" {
			missing = append(missing, name)
		}
		return value
	}
	cfg := Config{
		Name:       get("NODE_NAME"),
		StateDir:   get("NODE_STATE_DIR"),
		DirectAddr: get("DIRECT_ADDR"),
	}
	ownerText := get("OWNER_KEY")
	kindsText := get("ALLOWED_KINDS")
	gatewaysText := get("PKARR_GATEWAYS")
	relaysText := get("NOSTR_RELAYS")
	ownerEveryText := get("OWNER_RECORD_EVERY_S")
	reannounceText := get("REANNOUNCE_EVERY_S")
	if len(missing) > 0 {
		return cfg, fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", "))
	}
	if err := checkDirectAddr(cfg.DirectAddr); err != nil {
		return cfg, err
	}
	owner, err := wire.PublicKey(ownerText)
	if err != nil {
		return cfg, errors.New("OWNER_KEY is not b64 of 32 bytes")
	}
	cfg.OwnerKey = owner
	cfg.Gateways = wire.CommaList(gatewaysText)
	cfg.Relays = wire.CommaList(relaysText)
	if err := wire.CheckURLs("PKARR_GATEWAYS", cfg.Gateways, "http://", "https://"); err != nil {
		return cfg, err
	}
	if err := wire.CheckURLs("NOSTR_RELAYS", cfg.Relays, "ws://", "wss://"); err != nil {
		return cfg, err
	}
	kinds := wire.CommaList(kindsText)
	if err := wire.CheckKinds(kinds); err != nil {
		return cfg, fmt.Errorf("ALLOWED_KINDS: %w; the kinds a node knows are %s", err, strings.Join(slices.Sorted(maps.Keys(wire.Kinds)), ","))
	}
	cfg.AllowedKinds = map[string]bool{}
	for _, kind := range kinds {
		cfg.AllowedKinds[kind] = true
	}
	if cfg.OwnerRecordEvery, err = seconds("OWNER_RECORD_EVERY_S", ownerEveryText); err != nil {
		return cfg, err
	}
	if cfg.ReannounceEvery, err = seconds("REANNOUNCE_EVERY_S", reannounceText); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// checkDirectAddr: DIRECT_ADDR is host:port with a port from 1 to 65535, which serveDirect listens on.
func checkDirectAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if number, convErr := strconv.Atoi(port); err != nil || host == "" || convErr != nil || number < 1 || number > 65535 {
		return fmt.Errorf("DIRECT_ADDR %q is not host:port with a port from 1 to 65535", addr)
	}
	return nil
}

func seconds(name, text string) (time.Duration, error) {
	value, err := strconv.Atoi(text)
	if err != nil || value < 1 {
		return 0, fmt.Errorf("%s is not a whole number of seconds of at least 1", name)
	}
	return time.Duration(value) * time.Second, nil
}

func (cfg Config) kindList() []string { return slices.Sorted(maps.Keys(cfg.AllowedKinds)) }

const nodeKeyFile = "node-key.txt"

// loadOrCreateKey reads NODE_STATE_DIR/node-key.txt (32-byte seed, b64 text). A missing file is created with mode
// 0600 through atomicfile.Write, so a crash leaves no file or a whole one; an existing one is never replaced.
func loadOrCreateKey(stateDir string) (ed25519.PrivateKey, error) {
	path := filepath.Join(stateDir, nodeKeyFile)
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, genErr
		}
		return priv, atomicfile.Write(path, []byte(wire.B64(priv.Seed())), 0o600)
	}
	if err != nil {
		return nil, err
	}
	return readNodeKey(path)
}

func readNodeKey(path string) (ed25519.PrivateKey, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := wire.Unb64(strings.TrimSpace(string(text)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s does not hold a b64 32-byte seed", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
