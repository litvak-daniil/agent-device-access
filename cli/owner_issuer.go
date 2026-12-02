package cli

import (
	"crypto/ed25519"
	"fmt"
	"net/http"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// issuerMode never reads the local owner key or the local ledger: the issuer holds both.
type issuerMode struct {
	issuer *issuer
	out    *output
}

func (m *issuerMode) ensureKey() error { return nil }

func (m *issuerMode) publicKey() (ed25519.PublicKey, error) { return m.issuer.ownerKey() }

func (m *issuerMode) signInvite(invite wire.Invite) (string, error) {
	return m.issuer.signInvite(invite)
}

// When it fails, add again registers the device: the device runs the new line and keeps its node key.
func (m *issuerMode) registerDevice(device, nodeKey string) error {
	if err := m.issuer.registerDevice(device, nodeKey); err != nil {
		return fmt.Errorf("%s is pinned (node key %s), but the issuer did not register it: %w; run device-access add %s again and its new line on the device",
			device, nodeKey, err, device)
	}
	m.out.say("registered %s in the issuer: node key %s", device, nodeKey)
	return nil
}

func (m *issuerMode) signPass(user string, sender ed25519.PrivateKey, devices, kinds []string, days int) (string, wire.Token, error) {
	answer, err := m.issuer.requestPass(passRequest{SenderKey: wire.B64(sender.Public().(ed25519.PublicKey)), Devices: devices, Kinds: kinds, Days: days, Sub: user})
	if err != nil {
		return "", wire.Token{}, err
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

func (m *issuerMode) revoke(jti string) error {
	status, answer, err := m.issuer.revoke(jti)
	if status == http.StatusNotFound {
		return fmt.Errorf("%w; that is %s, which knows only the passes it granted or imported", err, m.issuer.identityText())
	}
	if err != nil {
		return err
	}
	printResults(answer, m.out)
	if status == http.StatusBadGateway {
		if answer.Error == "" {
			return fmt.Errorf("the issuer answered 502 to POST /revoke without saying why; rev_seq %d is stored: run device-access revoke %s again", answer.RevSeq, jti)
		}
		return fmt.Errorf("the issuer: %s", withoutControls(answer.Error))
	}
	m.out.say("revoked %s: %s", jti, revokeTakesEffect)
	return nil
}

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
