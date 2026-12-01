package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// request asks the issuer for a pass for this machine's own key (docs/design/supabase-issuer.md §3.1.2): only the
// public key is sent. A pass inside the user's rule comes back at once and is kept as the default user, exactly as
// `use` keeps a bundle; any other request waits for the owner's approval, and the same request sent again then gets
// the pass for the same key.
func request(iss *issuer, store Store, devices, kinds []string, days int, agent string, out *output) error {
	for _, device := range devices {
		if !wire.NamePattern.MatchString(device) {
			return fmt.Errorf("%q is not a device name: 1-64 letters, digits, - or _", device)
		}
	}
	if err := wire.CheckKinds(kinds); err != nil {
		return err
	}
	if days < 1 || len(devices) == 0 {
		return errors.New("give the devices and --days of at least 1")
	}
	if agent != "" && !wire.AgentPattern.MatchString(agent) {
		return fmt.Errorf("--agent %q is not an agent name: 1-23 letters, digits or -", agent)
	}
	key, err := requestKey(store, agent)
	if err != nil {
		return err
	}
	// The renewal lock before the issuer is asked (cli/renewal.go): the pass and its item are then written while no
	// renewal writes either, and a lock that cannot be taken costs no pass.
	unlock, err := lockRenewal(runOutLockPatience)
	if err != nil {
		return err
	}
	defer unlock()
	asked := passRequest{SenderKey: wire.B64(key.Public().(ed25519.PublicKey)), Devices: devices, Kinds: kinds, Days: days, Agent: agent}
	status, answer, err := iss.requestPass(asked)
	if err != nil {
		return err
	}
	if status == http.StatusAccepted {
		requestID := withoutControls(answer.RequestID) // the issuer's text
		out.print(requestID)
		out.say("waiting for the owner's approval: ask the owner to run device-access approve %s, then run this request again", requestID)
		return nil
	}
	id, err := issuedIdentity(key, answer)
	if err != nil {
		return err
	}
	// The item first: a pass is never stored without the request that renews it. A pass the issuer says it granted
	// from the owner's approval gets it too, with its renewal off (grantedRenewal).
	if err := writeJSON(store, renewalAccount(id.name), grantedRenewal(id.token.Jti, asked, answer.Via)); err != nil {
		return err
	}
	if err := keep(store, id, out); err != nil {
		return err
	}
	out.print(fmt.Sprintf("pass of %s: jti %s, expires %s", id.name, id.token.Jti, passExpiry(id.token.Exp)))
	return nil
}

// requestKey is the user's own key for the agent name: made on the first request and kept in the store, so that a
// request the owner approved is granted to the same key when it is sent again (§3.3.4), and a renewal keeps the key.
func requestKey(store Store, agent string) (ed25519.PrivateKey, error) {
	account := requestKeyAccount(agent)
	seed, found, err := store.Read(account)
	if err != nil {
		return nil, err
	}
	if found {
		key, err := wire.Seed(seed)
		if err != nil {
			return nil, fmt.Errorf("%s in %s: %w", account, store.Where(), err)
		}
		return key, nil
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return key, store.Write(account, wire.B64(key.Seed()))
}

// approve lists the requests that wait for the owner (no id), or approves one.
func approve(iss *issuer, id string, out *output) error {
	if id != "" {
		if err := iss.approve(id); err != nil {
			return err
		}
		out.say("approved %s; the user gets the pass by running the same request again", id)
		return nil
	}
	requests, err := iss.pending()
	if err != nil {
		return err
	}
	if len(requests) == 0 {
		out.say("no request waits for approval")
		return nil
	}
	orDash := func(text string) string {
		if text == "" {
			return "-"
		}
		return text
	}
	for _, r := range requests {
		out.print(fmt.Sprintf("%s  %s  devices %s  kinds %s  days %d  agent %s  since %s",
			withoutControls(r.ID), orDash(withoutControls(r.Email)), strings.Join(r.Devices, ","), strings.Join(r.Kinds, ","), r.Days, orDash(withoutControls(r.Agent)), withoutControls(r.CreatedAt)))
	}
	out.say("approve one with: device-access approve <id>")
	return nil
}
