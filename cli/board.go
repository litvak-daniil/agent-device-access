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
	"github.com/litvak-daniil/agent-device-access/internal/filelock"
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

// board keeps the highest timestamp verified per key (CONTRACT.md, "Board" 3), so no later call takes an older record.
type board struct {
	client *pkarr.Client
	floor  string
}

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

// newest: a packet older than one verified before is an error, and a newer one raises the floor.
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

// Unlike newest, an older packet is no error here: the caller compares, and a write's read-back reports a stale board.
func (b *board) highest(key ed25519.PublicKey) (timestamp uint64, answered bool, results []pkarr.Result, err error) {
	packet, results := b.client.GetNewest(context.Background(), key)
	var served uint64
	if packet != nil {
		served = packet.Timestamp
	}
	seen, err := b.raiseFloor(pkarr.ZEncode(key), served)
	return max(seen, served), gatewaysAnswered(packet, results), results, err
}

// As the issuer counts an answer (handlers.ts): a packet whose signature checks, or a gateway's 404 for the key.
func gatewaysAnswered(packet *pkarr.Packet, results []pkarr.Result) bool {
	return packet != nil || slices.ContainsFunc(results, holdsNoRecord)
}

func holdsNoRecord(result pkarr.Result) bool {
	return result.Err == nil && result.Status == http.StatusNotFound
}

func lockBeside(path string) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := filelock.Lock(lock); err != nil {
		lock.Close()
		return nil, err
	}
	return func() { filelock.Unlock(lock); lock.Close() }, nil
}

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

func openKnownDevices() (knownDevices, error) {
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

// pin and unpin hold the file's lock, so one never loses the other's change. pin reads the pins inside the lock: a
// name pinned already keeps its key, and another key for it is refused, so two adds for one name pin one device.
func (k knownDevices) pin(device, key string) error {
	unlock, err := lockBeside(k.path)
	if err != nil {
		return err
	}
	defer unlock()
	pins, err := k.pinned()
	if err != nil {
		return err
	}
	if pinned, found := pins[device]; found && pinned == key {
		return nil
	} else if found {
		return fmt.Errorf("%s already pins %s for %s, but the device that joined has %s; if it was reinstalled with --purge, compare the key its join printed and remove its line",
			k.path, pinned, device, key)
	}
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
