package node

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// Check says, one line each, whether the installed node works: the service runs, the node key is there, the direct
// port answers as this node, the gateways serve its device record, and relays hold its subscription. An error when
// any check failed.
func Check() error {
	if err := requireRootOnSystemd(); err != nil {
		return err
	}
	failed := 0
	report := func(ok bool, format string, args ...any) {
		mark := "PASS"
		if !ok {
			mark, failed = "FAIL", failed+1
		}
		fmt.Printf(mark+" "+format+"\n", args...)
	}
	state, _ := exec.Command("systemctl", "is-active", unitName).Output()
	report(strings.TrimSpace(string(state)) == "active", "service %s is %s", unitName, strings.TrimSpace(string(state)))

	priv, err := readNodeKey(filepath.Join(installStateDir, nodeKeyFile))
	if err != nil {
		report(false, "node key: %v; join installs one", err)
		return errors.New("the node is not installed")
	}
	pub := priv.Public().(ed25519.PublicKey)
	report(true, "node key %s (%s/%s)", wire.B64(pub), installStateDir, nodeKeyFile)

	env, err := readEnvFile(envFile)
	if err != nil {
		report(false, "%s: %v; join writes it", envFile, err)
		return errors.New("the node is not installed")
	}

	health, err := readHealth(installDirect)
	switch {
	case err != nil:
		report(false, "direct port %s: %v; see: journalctl -u %s -n 50", installDirect, err, unitName)
	default:
		report(health.Name == env["NODE_NAME"] && health.NodeKey == wire.B64(pub), "direct port %s answers as %s with node key %s", installDirect, health.Name, health.NodeKey)
	}

	served := boardCheck(pub, wire.CommaList(env["PKARR_GATEWAYS"]))
	report(served.ok, "device record on the board: %s", served.detail)

	relays := wire.CommaList(env["NOSTR_RELAYS"])
	up := 0
	parts := make([]string, 0, len(relays))
	for _, relay := range relays {
		state := "no subscription"
		if health.Relays[relay] {
			state, up = "subscribed", up+1
		}
		parts = append(parts, relay+" "+state)
	}
	report(up > 0, "relays holding the node's subscription: %d of %d (%s)", up, len(relays), strings.Join(parts, ", "))

	if failed > 0 {
		return fmt.Errorf("%d checks failed; see: journalctl -u %s -n 50", failed, unitName)
	}
	return nil
}

type boardState struct {
	ok     bool
	detail string
}

// boardCheck reads the node's key from each gateway on its own: at least one must serve a device record that the
// node's key signed.
func boardCheck(pub ed25519.PublicKey, gateways []string) boardState {
	state := boardState{}
	parts := make([]string, 0, len(gateways))
	for _, gateway := range gateways {
		one := &pkarr.Client{Gateways: []string{gateway}, HTTP: pkarr.HTTPClient()}
		packet, results := one.GetNewest(context.Background(), pub)
		if packet == nil {
			parts = append(parts, results[0].String())
			continue
		}
		record, err := records.ParseDevice(pub, *packet)
		if err != nil {
			parts = append(parts, fmt.Sprintf("%s: not a device record: %v", gateway, err))
			continue
		}
		age := time.Since(time.UnixMicro(int64(record.Timestamp))).Round(time.Second)
		parts = append(parts, fmt.Sprintf("%s: published %v ago by node %s", gateway, age, record.NodeVersion))
		state.ok = true
	}
	state.detail = strings.Join(parts, "; ")
	return state
}

func readHealth(addr string) (healthReply, error) {
	resp, err := wire.NoRedirectHTTP(5 * time.Second).Get("http://" + addr + "/health")
	if err != nil {
		return healthReply{}, err
	}
	defer resp.Body.Close()
	var reply healthReply
	return reply, json.NewDecoder(resp.Body).Decode(&reply)
}

// readEnvFile reads node.env, the `NAME=value` lines join wrote.
func readEnvFile(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	env := map[string]string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if name, value, ok := strings.Cut(strings.TrimSpace(scanner.Text()), "="); ok {
			env[name] = value
		}
	}
	return env, scanner.Err()
}
