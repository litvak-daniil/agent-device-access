package node

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// Check returns an error when any check of the installed node failed.
func Check() error {
	if err := requireAdmin(); err != nil {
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
	running, line := serviceState()
	report(running, "%s", line)

	priv, err := readNodeKey(filepath.Join(installed.stateDir, nodeKeyFile))
	if err != nil {
		report(false, "node key: %v; join installs one", err)
		return errors.New("the node is not installed")
	}
	pub := priv.Public().(ed25519.PublicKey)
	report(true, "node key %s (%s)", wire.B64(pub), filepath.Join(installed.stateDir, nodeKeyFile))

	env, err := readEnvFile(installed.envFile)
	if err != nil {
		report(false, "%s: %v; join writes it", installed.envFile, err)
		return errors.New("the node is not installed")
	}

	direct, err := directOf(env)
	if err != nil {
		report(false, "%s: %v; join writes it", installed.envFile, err)
	}
	health, err := readHealth(direct)
	if err != nil {
		report(false, "direct port %s: %v; see: %s", direct, err, logTail)
	} else {
		report(health.Name == env["NODE_NAME"] && health.NodeKey == wire.B64(pub), "direct port %s answers as %s with node key %s", direct, health.Name, health.NodeKey)
	}

	served, detail := boardCheck(pub, wire.CommaList(env["PKARR_GATEWAYS"]))
	report(served, "device record on the board: %s", detail)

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
		return fmt.Errorf("%d checks failed; see: %s", failed, logTail)
	}
	return nil
}

func boardCheck(pub ed25519.PublicKey, gateways []string) (served bool, detail string) {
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
		served = true
	}
	return served, strings.Join(parts, "; ")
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

// Falls back to installDirect so that check still looks where join puts the port.
func directOf(env map[string]string) (string, error) {
	if err := checkDirectAddr(env["DIRECT_ADDR"]); err != nil {
		return installDirect, err
	}
	return env["DIRECT_ADDR"], nil
}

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
