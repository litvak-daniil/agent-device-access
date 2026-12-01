package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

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

// An existing owner key is never replaced.
func (m *localMode) init() error {
	_, found, err := m.store.Read(ownerKeyAccount)
	if err != nil {
		return err
	}
	if found {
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

// Nothing to do: signPass reads the node keys from known_devices, where the device is pinned.
func (m *localMode) registerDevice(string, string) error { return nil }

func (m *localMode) signPass(user string, sender ed25519.PrivateKey, devices, kinds []string, days int) (string, wire.Token, error) {
	ownerKey, err := m.key()
	if err != nil {
		return "", wire.Token{}, err
	}
	pins, err := m.known.pinned()
	if err != nil {
		return "", wire.Token{}, err
	}
	// In whole seconds, not a time.Duration: days is checked to 1..maxPassDays (owner.pass), and seconds cannot overflow.
	exp := time.Now().Unix() + int64(days)*int64(day/time.Second)
	token := wire.Token{V: wire.Version, Typ: "token", Sub: user, Kinds: kinds, Exp: float64(exp)}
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

// The new state is stored before it is published, so the same revoke run again publishes it once more.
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
		exp, known = passes[jti]
	}
	// A pass expired over a day ago is no longer listed (current): revoking it would list nothing, so it is refused.
	if _, listed := current(map[string]float64{jti: exp})[jti]; !known || !listed {
		return fmt.Errorf("%s is not a pass this owner granted, or it expired over a day ago (then every device refuses it as expired)", jti)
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
	jtis := slices.Sorted(maps.Keys(state.Revoked))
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
	m.out.say("revoked %s; owner record rev_seq %d with %d unexpired revoked passes published; %s", jti, state.RevSeq, len(jtis), revokeTakesEffect)
	return nil
}

// One writer of the owner record: one newer than the Mac's last state came from another writer (the issuer), and
// writing the Mac's state over it would drop every pass that writer revoked. A read no gateway answered stops here.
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

func (m *localMode) removeDevice(device string, pinned bool) error {
	if !pinned {
		return fmt.Errorf("no device %s in %s: device-access devices lists them", device, m.known.path)
	}
	return nil
}
