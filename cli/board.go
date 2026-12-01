package cli

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/wire"
)

func listFromEnv(name string, fallback []string) []string {
	if value := os.Getenv(name); value != "" {
		return wire.CommaList(value)
	}
	return fallback
}

func gateways() []string { return listFromEnv("DEVICE_ACCESS_GATEWAYS", wire.PublicGateways) }

func relays() []string { return listFromEnv("DEVICE_ACCESS_RELAYS", wire.PublicRelays) }

// board is the gateways plus the highest timestamp this client verified per key (CONTRACT.md, "Board" 3), kept in
// <config dir>/board-timestamps.json, so that no later call takes an older record.
type board struct {
	client *pkarr.Client
	floor  string
}

// openBoard keeps the floor next to the known_devices file, where the CLI of 16b7710 kept it too.
func openBoard() (*board, error) {
	known, err := openKnownDevices()
	if err != nil {
		return nil, err
	}
	client := &pkarr.Client{Gateways: gateways(), HTTP: pkarr.HTTPClient()}
	return &board{client: client, floor: filepath.Join(filepath.Dir(known.path), "board-timestamps.json")}, nil
}

func (b *board) put(key ed25519.PrivateKey, entries []string, timestamp uint64) ([]pkarr.Result, error) {
	pub := key.Public().(ed25519.PublicKey)
	v, err := pkarr.BuildRecord(pub, entries)
	if err != nil {
		return nil, err
	}
	packet, err := pkarr.Sign(key, timestamp, v)
	if err != nil {
		return nil, err
	}
	return b.client.PutAll(context.Background(), pub, packet), nil
}

// verified is every packet a gateway serves under the key whose signature checks.
func (b *board) verified(key ed25519.PublicKey) ([]pkarr.Packet, []pkarr.Result) {
	var packets []pkarr.Packet
	results := make([]pkarr.Result, len(b.client.Gateways))
	for i, gateway := range b.client.Gateways {
		one := &pkarr.Client{Gateways: []string{gateway}, HTTP: b.client.HTTP}
		packet, answers := one.GetNewest(context.Background(), key)
		results[i] = answers[0]
		if packet != nil {
			packets = append(packets, *packet)
		}
	}
	return packets, results
}

// newest is the verified packet with the highest timestamp, or nil. One older than a timestamp verified before is an
// error, and a newer one raises the floor.
func (b *board) newest(key ed25519.PublicKey) (*pkarr.Packet, []pkarr.Result, error) {
	packet, results := b.client.GetNewest(context.Background(), key)
	if packet == nil {
		return nil, results, nil
	}
	name := pkarr.ZEncode(key)
	seen, err := b.raiseFloor(name, packet.Timestamp)
	if err != nil {
		return nil, results, err
	}
	if packet.Timestamp < seen {
		return nil, results, fmt.Errorf("the newest record the gateways serve under %s has timestamp %d, older than %d seen before (%s); it is not taken",
			name, packet.Timestamp, seen, pkarr.ResultsText(results))
	}
	return packet, results, nil
}

// highest is the highest timestamp verified under the key: that of the newest packet the gateways serve now (its
// signature checked) or the highest seen before, whichever is higher; 0 when there is neither. It raises the floor as
// newest does, but a packet older than one seen before is no error here: the caller compares, and a write's read-back
// reports a stale board. answered is false when no gateway answered the read, as the issuer counts an answer
// (answered, handlers.ts): none served a packet whose signature checks and none said it holds no record (404); the
// results say why.
func (b *board) highest(key ed25519.PublicKey) (timestamp uint64, answered bool, results []pkarr.Result, err error) {
	packet, results := b.client.GetNewest(context.Background(), key)
	var served uint64
	if packet != nil {
		served = packet.Timestamp
	}
	seen, err := b.raiseFloor(pkarr.ZEncode(key), served)
	return max(seen, served), gatewaysAnswered(packet, results), results, err
}

// gatewaysAnswered is whether a read of the board got an answer, as the issuer counts one: a packet whose signature checks,
// or a gateway that said it holds no record under the key.
func gatewaysAnswered(packet *pkarr.Packet, results []pkarr.Result) bool {
	return packet != nil || slices.ContainsFunc(results, holdsNoRecord)
}

// holdsNoRecord: the gateway answered that it holds no record under the key.
func holdsNoRecord(result pkarr.Result) bool {
	return result.Err == nil && result.Status == http.StatusNotFound
}

// lockBeside takes the exclusive lock of path+".lock", which a read-modify-write of path holds, since two CLI
// processes may run at once. The returned function lets it go.
func lockBeside(path string) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(lock); err != nil {
		lock.Close()
		return nil, err
	}
	return func() { unlockFile(lock); lock.Close() }, nil
}

// raiseFloor returns the highest timestamp seen for the name before this call, and raises it to timestamp. The file
// is locked, since two CLI processes may run at once.
func (b *board) raiseFloor(name string, timestamp uint64) (uint64, error) {
	unlock, err := lockBeside(b.floor)
	if err != nil {
		return 0, err
	}
	defer unlock()
	seen := map[string]uint64{}
	if raw, err := os.ReadFile(b.floor); err == nil {
		if err := json.Unmarshal(raw, &seen); err != nil {
			return 0, fmt.Errorf("%s does not parse: %w", b.floor, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	before := seen[name]
	if timestamp <= before {
		return before, nil
	}
	seen[name] = timestamp
	raw, err := json.Marshal(seen)
	if err != nil {
		return 0, err
	}
	return before, atomicfile.Write(b.floor, raw, 0o600)
}

// knownDevices is the owner's enrolled devices, like ssh's known_hosts: one line `<device> <node key>`.
type knownDevices struct{ path string }

// openKnownDevices: the file DEVICE_ACCESS_KNOWN_DEVICES names (as in 16b7710), else <config dir>/known_devices.
func openKnownDevices() (knownDevices, error) {
	if path := os.Getenv("DEVICE_ACCESS_KNOWN_DEVICES"); path != "" {
		return knownDevices{path: path}, nil
	}
	dir, err := configDir()
	return knownDevices{path: filepath.Join(dir, "known_devices")}, err
}

func (k knownDevices) pinned() (map[string]string, error) {
	pins := map[string]string{}
	file, err := os.Open(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return pins, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for number := 1; scanner.Scan(); number++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		device, key, ok := strings.Cut(line, " ")
		if previous, twice := pins[device]; !ok || !wire.NamePattern.MatchString(device) || (twice && previous != key) {
			return nil, fmt.Errorf("%s:%d is not `<device> <node key>` or pins a device twice", k.path, number)
		}
		pins[device] = key
	}
	return pins, scanner.Err()
}

// pin appends the device's line; pin and unpin hold the file's lock, so one never loses the other's change.
func (k knownDevices) pin(device, key string) error {
	unlock, err := lockBeside(k.path)
	if err != nil {
		return err
	}
	defer unlock()
	file, err := os.OpenFile(k.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := fmt.Fprintf(file, "%s %s\n", device, key); err != nil {
		return err
	}
	return file.Sync()
}

// unpin drops the device's line, writing the file as the store writes its items.
func (k knownDevices) unpin(device string) error {
	unlock, err := lockBeside(k.path)
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(k.path)
	if err != nil {
		return err
	}
	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		name, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if strings.TrimSpace(line) != "" && name != device {
			kept = append(kept, line)
		}
	}
	text := strings.Join(kept, "\n")
	if text != "" {
		text += "\n"
	}
	return atomicfile.Write(k.path, []byte(text), 0o600)
}
