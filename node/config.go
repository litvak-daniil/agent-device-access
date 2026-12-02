package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	configFile  = "node.json"
	loginFile   = "login.json"
	nodeKeyFile = "node-key.txt"

	DefaultHealthAddr = "127.0.0.1:7701"
)

// DefaultDir is the state directory join and run use without --dir.
var DefaultDir = installed.stateDir

// Config is node.json, written by join.
type Config struct {
	Name       string   `json:"name"`
	OwnerKey   string   `json:"owner_key"`
	Hub        string   `json:"hub"`
	HubKey     string   `json:"hub_key"`
	Kinds      []string `json:"kinds"`
	HealthAddr string   `json:"health_addr"`
}

func loadConfig(dir string) (Config, error) {
	var cfg Config
	path := filepath.Join(dir, configFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("%w; join writes it", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if !wire.NamePattern.MatchString(cfg.Name) {
		return cfg, fmt.Errorf("%s: the name %q is not 1-64 letters, digits, - or _", path, cfg.Name)
	}
	if _, err := wire.PublicKey(cfg.OwnerKey); err != nil {
		return cfg, fmt.Errorf("%s: owner_key: %w", path, err)
	}
	if err := wire.CheckHub(cfg.Hub, cfg.HubKey); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if err := wire.CheckKinds(cfg.Kinds); err != nil {
		return cfg, fmt.Errorf("%s: kinds: %w", path, err)
	}
	if err := checkHealthAddr(cfg.HealthAddr); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func checkHealthAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if number, convErr := strconv.Atoi(port); err != nil || host == "" || convErr != nil || number < 1 || number > 65535 {
		return fmt.Errorf("the health address %q is not host:port with a port from 1 to 65535", addr)
	}
	return nil
}

// login is login.json: the device's Auth user, and its session once run has logged in.
type login struct {
	Email        string `json:"email"`
	Password     string `json:"password"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"`
	UserID       string `json:"user_id"`
}

func loadLogin(dir string) (login, error) {
	var l login
	path := filepath.Join(dir, loginFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return l, fmt.Errorf("%w; join writes it", err)
	}
	if err := json.Unmarshal(raw, &l); err != nil || l.Email == "" || l.Password == "" {
		return l, fmt.Errorf("%s does not hold the device's email and password", path)
	}
	return l, nil
}

func writeJSONFile(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(raw, '\n'), 0o600)
}

// An existing key is never replaced; a new one is written whole, mode 0600.
func loadOrCreateKey(dir string) (ed25519.PrivateKey, error) {
	priv, err := readNodeKey(dir)
	if !errors.Is(err, os.ErrNotExist) {
		return priv, err
	}
	_, priv, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return priv, atomicfile.Write(filepath.Join(dir, nodeKeyFile), []byte(wire.B64(priv.Seed())), 0o600)
}

func readNodeKey(dir string) (ed25519.PrivateKey, error) {
	path := filepath.Join(dir, nodeKeyFile)
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	priv, err := wire.Seed(strings.TrimSpace(string(text)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return priv, nil
}

func publicKeyText(priv ed25519.PrivateKey) string {
	return wire.B64(priv.Public().(ed25519.PublicKey))
}
