package cli

import (
	"crypto/ed25519"
	"fmt"
	"math"
	"net/http"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// issuerMode is the owner key in the issuer (DEVICE_ACCESS_ISSUER set, docs/design/supabase-issuer.md §3): the issuer
// signs the invites and passes, keeps the ledger of passes and the revocations, and publishes the owner record. The
// local owner-key item is never read, and the passes and revocations items are never written; only import reads those
// two, once, to hand them to the issuer.
type issuerMode struct {
	issuer *issuer
	store  Store
	out    *output
}

func (m *issuerMode) init() error {
	return fmt.Errorf("the owner key lives in the issuer (%s is set); init makes a local owner key only in the local mode", issuerEnv)
}

// ensureKey has nothing to make: the issuer holds the owner key.
func (m *issuerMode) ensureKey() error { return nil }

func (m *issuerMode) publicKey() (ed25519.PublicKey, error) { return m.issuer.ownerKey() }

func (m *issuerMode) signInvite(invite wire.Invite) (string, error) {
	return m.issuer.signInvite(invite)
}

// registerDevice gives the issuer the pinned node key, which it puts in passes. It runs before add or enroll uses the
// invite up, so that enroll can register the device again when this call fails.
func (m *issuerMode) registerDevice(device, nodeKey string) error {
	if err := m.issuer.registerDevice(device, nodeKey); err != nil {
		return fmt.Errorf("%s is pinned (node key %s), but the issuer did not register it: %w; the invite is kept: run device-access enroll %s",
			device, nodeKey, err, device)
	}
	m.out.say("registered %s in the issuer: node key %s", device, nodeKey)
	return nil
}

// signPass has the issuer sign the pass as the owner (POST /pass with "sub": an admin's pass, no rule applies); only
// the sender's public key is sent. The issuer keeps the ledger of passes and finds the devices' keys.
func (m *issuerMode) signPass(user string, sender ed25519.PrivateKey, devices, kinds []string, days int) (string, wire.Token, error) {
	status, answer, err := m.issuer.requestPass(passRequest{SenderKey: wire.B64(sender.Public().(ed25519.PublicKey)), Devices: devices, Kinds: kinds, Days: days, Sub: user})
	if err != nil {
		return "", wire.Token{}, err
	}
	if status != http.StatusOK {
		return "", wire.Token{}, fmt.Errorf("the issuer put the pass of %s up for approval (request %s) instead of signing it: an owner's pass needs a login listed in the issuer's ISSUER_ADMINS", user, withoutControls(answer.RequestID))
	}
	id, err := issuedIdentity(sender, answer)
	if err != nil {
		return "", wire.Token{}, err
	}
	if id.name != user {
		return "", wire.Token{}, fmt.Errorf("the issuer signed a pass for %s, not for %s", id.name, user)
	}
	return id.pass, id.token, nil
}

// revoke has the issuer revoke the pass (the owner any pass, a user his own) and publish the owner record, and prints
// what each gateway answered.
func (m *issuerMode) revoke(jti string) error {
	status, answer, err := m.issuer.revoke(jti)
	if err != nil {
		return err
	}
	for _, result := range answer.Results { // the issuer's text, cleaned as errorText cleans it
		m.out.print(fmt.Sprintf("%s  %s  %s", withoutControls(result.Gateway), withoutControls(fmt.Sprint(result.Status)), withoutControls(result.Detail)))
	}
	if status == http.StatusBadGateway {
		if answer.Error == "" {
			return fmt.Errorf("the issuer answered 502 to POST /revoke without saying why; rev_seq %d is stored: run device-access revoke %s again", answer.RevSeq, jti)
		}
		return fmt.Errorf("the issuer: %s", withoutControls(answer.Error))
	}
	m.out.say("revoked %s; the issuer published owner record rev_seq %d; devices take it within 5 min. A device offline for more than about 2 hours, while no other device is online to re-announce the record, may miss it: run this revoke again when it is back", jti, answer.RevSeq)
	return nil
}

// importLedger sends this Mac's ledger to the issuer (POST /import, §3.8.5): the owner-record state and revoked passes
// of the revocations item and the granted passes of the passes item, so that the issuer publishes above the Mac's
// record and can revoke the Mac's passes. The owner key is never read. An exp is sent in whole seconds, rounded up: the
// Python CLI of 16b7710 kept fractions, and a revoked pass then stays listed no shorter than the Mac listed it.
func (m *issuerMode) importLedger() error {
	passes, err := readJSON[map[string]float64](m.store, passesAccount)
	if err != nil {
		return err
	}
	state, err := readJSON[revocations](m.store, revocationsAccount)
	if err != nil {
		return err
	}
	if len(passes) == 0 && len(state.Revoked) == 0 && state.TimestampUs == 0 {
		return fmt.Errorf("%s holds no %s and no %s: nothing to import; run import on the Mac that held the owner key, with its store", m.store.Where(), passesAccount, revocationsAccount)
	}
	body := importBody{RevSeq: state.RevSeq, TimestampUs: state.TimestampUs, Revoked: wholeSeconds(state.Revoked), Passes: wholeSeconds(passes)}
	answer, err := m.issuer.importLedger(body)
	if err != nil {
		return err
	}
	m.out.print(answer)
	m.out.say("sent %d passes and %d revoked passes of owner record rev_seq %d (timestamp %d) from %s; the line above is the issuer's answer",
		len(body.Passes), len(body.Revoked), body.RevSeq, body.TimestampUs, m.store.Where())
	return nil
}

// wholeSeconds is {jti: exp} with each exp rounded up to whole seconds, never nil, so that it is sent as {}.
func wholeSeconds(exps map[string]float64) map[string]int64 {
	whole := make(map[string]int64, len(exps))
	for jti, exp := range exps {
		whole[jti] = int64(math.Ceil(exp))
	}
	return whole
}

func (m *issuerMode) approve(id string) error { return approve(m.issuer, id, m.out) }

// removeDevice has the issuer take the device off its list (POST /device-remove): the owner any device, a member who may
// add devices one he added.
func (m *issuerMode) removeDevice(device string, _ bool) error {
	var answer struct {
		Removed string `json:"removed"`
	}
	if _, err := m.issuer.call(http.MethodPost, "/device-remove", map[string]string{"name": device}, &answer); err != nil {
		return err
	}
	if answer.Removed != device {
		return fmt.Errorf("the issuer answered POST /device-remove for %q, not for %s", withoutControls(answer.Removed), device)
	}
	return nil
}
