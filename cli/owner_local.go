package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"time"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// localMode is the owner key on this machine (DEVICE_ACCESS_ISSUER unset): the store holds the owner key, the ledger
// of passes and the revocations, and the CLI signs and publishes everything itself.
type localMode struct {
	store Store
	known knownDevices
	board *board
	out   *output
}

func (m *localMode) key() (ed25519.PrivateKey, error) {
	seed, found, err := m.store.Read(ownerKeyAccount)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("no owner key in %s: run device-access init", m.store.Where())
	}
	return wire.Seed(seed)
}

// init makes the owner key; an existing one is never replaced.
func (m *localMode) init() error {
	if _, found, err := m.store.Read(ownerKeyAccount); err != nil || found {
		if err != nil {
			return err
		}
		return fmt.Errorf("%s already holds an owner key; init never replaces one", m.store.Where())
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := m.store.Write(ownerKeyAccount, wire.B64(key.Seed())); err != nil {
		return err
	}
	m.out.say("owner key created in %s; public key %s; whoever can read it can sign passes", m.store.Where(), wire.B64(key.Public().(ed25519.PublicKey)))
	return nil
}

// ensureKey runs init when the store holds no owner key, so that add works without init.
func (m *localMode) ensureKey() error {
	_, found, err := m.store.Read(ownerKeyAccount)
	if err != nil || found {
		return err
	}
	return m.init()
}

func (m *localMode) publicKey() (ed25519.PublicKey, error) {
	key, err := m.key()
	if err != nil {
		return nil, err
	}
	return key.Public().(ed25519.PublicKey), nil
}

func (m *localMode) signInvite(invite wire.Invite) (string, error) {
	key, err := m.key()
	if err != nil {
		return "", err
	}
	return wire.Sign(key, invite)
}

// registerDevice has nothing to do: signPass reads the node keys from known_devices, where the device is pinned.
func (m *localMode) registerDevice(string, string) error { return nil }

// signPass signs the pass with the owner key for the devices pinned in known_devices, and keeps its id and expiry in
// the ledger of passes for revoke.
func (m *localMode) signPass(user string, sender ed25519.PrivateKey, devices, kinds []string, days int) (string, wire.Token, error) {
	ownerKey, err := m.key()
	if err != nil {
		return "", wire.Token{}, err
	}
	pins, err := m.known.pinned()
	if err != nil {
		return "", wire.Token{}, err
	}
	token := wire.Token{V: wire.Version, Typ: "token", Sub: user, Kinds: kinds, Exp: float64(time.Now().Add(time.Duration(days) * day).Unix())}
	for _, device := range devices {
		key, ok := pins[device]
		if !ok {
			return "", wire.Token{}, fmt.Errorf("%s is not enrolled, so there is no device key to put in the pass; run device-access add %s", device, device)
		}
		token.Hosts = append(token.Hosts, wire.HostEntry{Name: device, Key: key})
	}
	token.SenderKey = wire.B64(sender.Public().(ed25519.PublicKey))
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", wire.Token{}, err
	}
	token.Jti = hex.EncodeToString(jti)
	signed, err := wire.Sign(ownerKey, token)
	if err != nil {
		return "", wire.Token{}, err
	}
	if err := m.recordPass(token.Jti, token.Exp); err != nil {
		return "", wire.Token{}, err
	}
	return signed, token, nil
}

func (m *localMode) recordPass(jti string, exp float64) error {
	passes, err := readJSON[map[string]float64](m.store, passesAccount)
	if err != nil {
		return err
	}
	passes[jti] = exp
	return writeJSON(m.store, passesAccount, current(passes))
}

// revoke adds the jti to the owner record, publishes it through every gateway and reads it back. The new state is
// stored before it is published: when no gateway takes it, the same revoke run again publishes it once more.
func (m *localMode) revoke(jti string) error {
	ownerKey, err := m.key()
	if err != nil {
		return err
	}
	state, err := readJSON[revocations](m.store, revocationsAccount)
	if err != nil {
		return err
	}
	passes, err := readJSON[map[string]float64](m.store, passesAccount)
	if err != nil {
		return err
	}
	exp, known := state.Revoked[jti]
	if !known {
		if exp, known = passes[jti]; !known {
			return fmt.Errorf("%s is not a pass this owner granted, or it expired over a day ago (then every device refuses it as expired)", jti)
		}
	}
	pub := ownerKey.Public().(ed25519.PublicKey)
	if err := m.checkNoNewerOwnerRecord(pub, state.TimestampUs, jti); err != nil {
		return err
	}
	if state.Revoked == nil {
		state.Revoked = map[string]float64{}
	}
	state.Revoked[jti] = exp
	state.Revoked = current(state.Revoked)
	state.RevSeq++
	state.TimestampUs = max(uint64(time.Now().UnixMicro()), state.TimestampUs+1)
	jtis := make([]string, 0, len(state.Revoked))
	for revoked := range state.Revoked {
		jtis = append(jtis, revoked)
	}
	sort.Strings(jtis)
	entries := records.OwnerEntries(state.RevSeq, jtis)
	if _, err := pkarr.BuildRecord(pub, entries); err != nil {
		return fmt.Errorf("%d unexpired revoked passes do not fit one owner record (%w); nothing was stored", len(jtis), err)
	}
	if err := writeJSON(m.store, revocationsAccount, state); err != nil {
		return err
	}
	results, err := m.board.put(ownerKey, entries, state.TimestampUs)
	if err != nil {
		return err
	}
	if !pkarr.AnyOK(results) {
		return fmt.Errorf("no gateway took the owner record (%s); %s is stored: run device-access revoke %s again", pkarr.ResultsText(results), jti, jti)
	}
	packet, results, err := m.board.newest(pub)
	if err == nil && packet != nil {
		var record records.Owner
		if record, err = records.ParseOwner(pub, *packet); err == nil && (record.Timestamp != state.TimestampUs || record.RevSeq != state.RevSeq) {
			err = fmt.Errorf("the newest is rev_seq %d", record.RevSeq)
		}
	}
	if err != nil || packet == nil {
		return fmt.Errorf("after the write the gateways serve another owner record than rev_seq %d (%v; %s); it is stored: run device-access revoke %s again",
			state.RevSeq, err, pkarr.ResultsText(results), jti)
	}
	m.out.say("revoked %s; owner record rev_seq %d with %d unexpired revoked passes published; devices take it within 5 min. A device offline for more than about 2 hours, while no other device is online to re-announce the record, may miss it: run this revoke again when it is back", jti, state.RevSeq, len(jtis))
	return nil
}

// checkNoNewerOwnerRecord keeps the Mac from writing over an owner record it did not publish (§3.8.2, one writer of the
// owner record): before anything is stored or published, the newest owner record is read from every gateway and its
// signature checked with the owner key, as the read-back after the write does, and it is taken together with the
// highest timestamp verified under the owner key before (board-timestamps.json). One newer than the Mac's last state
// was published by another writer, the issuer after the move: a record built from the Mac's state alone would carry a
// higher timestamp and drop every pass that writer revoked. A board older than seen before is left to the read-back,
// as before this check; a board that serves no owner record and none seen before lets the write go. A read no gateway
// answered stops the revoke before anything is stored: a state stored then would be the last state the next try
// compares with, above the other writer's record, and that try would publish over it.
func (m *localMode) checkNoNewerOwnerRecord(pub ed25519.PublicKey, last uint64, jti string) error {
	highest, answered, results, err := m.board.highest(pub)
	if err != nil {
		return fmt.Errorf("before the write: %w; nothing was stored or published", err)
	}
	if !answered {
		return fmt.Errorf("before the write no gateway answered the read of the owner record (%s); nothing was stored or published: run device-access revoke %s again",
			pkarr.ResultsText(results), jti)
	}
	if highest > last {
		return fmt.Errorf("the board holds an owner record this Mac did not publish (timestamp %d): revoke through the issuer", highest)
	}
	return nil
}

func (m *localMode) importLedger() error { return needIssuer("import") }

func (m *localMode) approve(string) error { return needIssuer("approve") }

// removeDevice has nothing to do beyond the unpin owner.remove makes, but the device must be pinned here.
func (m *localMode) removeDevice(device string, pinned bool) error {
	if !pinned {
		return fmt.Errorf("no device %s in %s: device-access devices lists them", device, m.known.path)
	}
	return nil
}
