// Package records builds and reads the four board records of contract v3 (CONTRACT.md, "Board" 5): the device
// record under a node key, the owner record under the owner key, the enrollment record under an invite key, and the
// short-invite record under a short code's key.
package records

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// Version is the `v` entry of every board record of contract v3.
const Version = "dap/3"

// jtisPerEntry: a `revoked=` entry holds this many ids within one 255-byte TXT string (8 + 7*32 + 6 = 238).
const jtisPerEntry = 7

// Device says how to reach a node on the channel.
type Device struct {
	Timestamp   uint64
	Nostr       string // 64 lowercase hex, the x-only public key
	X25519      *ecdh.PublicKey
	Relays      []string
	NodeVersion string
}

func DeviceEntries(transport keys.Transport, relays []string, nodeVersion string) []string {
	entries := []string{
		"v=" + Version,
		"nostr=" + hex.EncodeToString(schnorr.SerializePubKey(transport.Nostr.PubKey())),
		"x25519=" + wire.B64(transport.X25519.PublicKey().Bytes()),
	}
	for _, relay := range relays {
		entries = append(entries, "relay="+relay)
	}
	return append(entries, "node="+nodeVersion)
}

func ParseDevice(key ed25519.PublicKey, packet pkarr.Packet) (Device, error) {
	fields, err := versioned(key, packet)
	if err != nil {
		return Device{}, err
	}
	record := Device{Timestamp: packet.Timestamp, Relays: fields["relay"]}
	if record.Nostr, err = single(fields, "nostr"); err != nil {
		return Device{}, err
	}
	if raw, err := hex.DecodeString(record.Nostr); err != nil || len(raw) != 32 || record.Nostr != strings.ToLower(record.Nostr) {
		return Device{}, errors.New("the device record's nostr is not 64 lowercase hex characters")
	}
	x25519, err := single(fields, "x25519")
	if err != nil {
		return Device{}, err
	}
	raw, err := wire.Unb64(x25519)
	if err == nil {
		record.X25519, err = ecdh.X25519().NewPublicKey(raw)
	}
	if err != nil {
		return Device{}, errors.New("the device record's x25519 is not b64 of 32 bytes")
	}
	if err := wire.CheckURLs("the device record's relays", record.Relays, "ws://", "wss://"); err != nil {
		return Device{}, err
	}
	if record.NodeVersion, err = single(fields, "node"); err != nil {
		return Device{}, err
	}
	return record, nil
}

// Owner says which tokens the owner revoked.
type Owner struct {
	Timestamp uint64
	RevSeq    int64
	Jtis      map[string]bool
}

// OwnerEntries packs the ids, in the order given, jtisPerEntry to a `revoked=` entry.
func OwnerEntries(revSeq int64, jtis []string) []string {
	entries := []string{"v=" + Version, fmt.Sprintf("rev_seq=%d", revSeq)}
	for start := 0; start < len(jtis); start += jtisPerEntry {
		entries = append(entries, "revoked="+strings.Join(jtis[start:min(start+jtisPerEntry, len(jtis))], ","))
	}
	return entries
}

func ParseOwner(key ed25519.PublicKey, packet pkarr.Packet) (Owner, error) {
	fields, err := versioned(key, packet)
	if err != nil {
		return Owner{}, err
	}
	revSeqText, err := single(fields, "rev_seq")
	if err != nil {
		return Owner{}, err
	}
	revSeq, err := strconv.ParseInt(revSeqText, 10, 64)
	if err != nil {
		return Owner{}, errors.New("the owner record's rev_seq is not a number")
	}
	record := Owner{Timestamp: packet.Timestamp, RevSeq: revSeq, Jtis: map[string]bool{}}
	for _, list := range fields["revoked"] {
		for _, jti := range strings.Split(list, ",") {
			if !wire.IDPattern.MatchString(jti) {
				return Owner{}, fmt.Errorf("revoked entry %q is not 32 lowercase hex characters", jti)
			}
			record.Jtis[jti] = true
		}
	}
	return record, nil
}

// Enrollment says which device key joined under which name.
type Enrollment struct {
	Timestamp uint64
	Name      string
	DeviceKey string // b64 of the node's Ed25519 public key
}

func EnrollmentEntries(name string, nodeKey ed25519.PublicKey) []string {
	return []string{"v=" + Version, "name=" + name, "device=" + wire.B64(nodeKey)}
}

func ParseEnrollment(key ed25519.PublicKey, packet pkarr.Packet) (Enrollment, error) {
	fields, err := versioned(key, packet)
	if err != nil {
		return Enrollment{}, err
	}
	record := Enrollment{Timestamp: packet.Timestamp}
	if record.Name, err = single(fields, "name"); err != nil {
		return Enrollment{}, err
	}
	if !wire.NamePattern.MatchString(record.Name) {
		return Enrollment{}, fmt.Errorf("the enrollment record's name %q is not a name", record.Name)
	}
	if record.DeviceKey, err = single(fields, "device"); err != nil {
		return Enrollment{}, err
	}
	if _, err := wire.PublicKey(record.DeviceKey); err != nil {
		return Enrollment{}, errors.New("the enrollment record's device is not b64 of 32 bytes")
	}
	return record, nil
}

// sealedPerEntry: an `invite=` entry holds this many characters of b64 within one 255-byte TXT string.
const sealedPerEntry = 255 - len("invite=")

// ShortInviteEntries holds a sealed invite (package shortcode) in `invite=` entries, b64 cut in order; with nothing
// sealed it is the used-up record that `add` publishes once the device joined.
func ShortInviteEntries(sealed []byte) []string {
	entries := []string{"v=" + Version}
	text := wire.B64(sealed)
	for len(text) > 0 {
		piece := text[:min(sealedPerEntry, len(text))]
		entries = append(entries, "invite="+piece)
		text = text[len(piece):]
	}
	return entries
}

// ParseShortInvite gives the sealed invite back, or nil for the used-up record.
func ParseShortInvite(key ed25519.PublicKey, packet pkarr.Packet) ([]byte, error) {
	fields, err := versioned(key, packet)
	if err != nil {
		return nil, err
	}
	if len(fields["invite"]) == 0 {
		return nil, nil
	}
	sealed, err := wire.Unb64(strings.Join(fields["invite"], ""))
	if err != nil {
		return nil, errors.New("the short-invite record's invite entries are not b64")
	}
	return sealed, nil
}

func versioned(key ed25519.PublicKey, packet pkarr.Packet) (map[string][]string, error) {
	fields, err := pkarr.RecordFields(key, packet.V)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(fields["v"], []string{Version}) {
		return nil, fmt.Errorf("not a record of contract v3 (v=%v)", fields["v"])
	}
	return fields, nil
}

func single(fields map[string][]string, name string) (string, error) {
	if len(fields[name]) != 1 {
		return "", fmt.Errorf("the record has %d %s entries, want 1", len(fields[name]), name)
	}
	return fields[name][0], nil
}
