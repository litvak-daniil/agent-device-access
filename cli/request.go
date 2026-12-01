package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// request asks the issuer for a pass for this machine's own key (docs/design/supabase-issuer.md §3.1.2): only the
// public key is sent. A pass inside the user's rule comes back at once and is kept as the default user, exactly as
// `use` keeps a bundle; any other request waits for the owner's approval: request prints its id on stdout and exits 1,
// as add does when the device has not joined yet (not done; the error says what to run next), and the same request
// sent again then gets the pass for the same key. devices ["*"] asks for every device registered now.
func request(iss *issuer, store Store, devices, kinds []string, days int, agent string, out *output) error {
	for _, device := range devices {
		if !wire.NamePattern.MatchString(device) && !isAllDevices(devices) {
			return fmt.Errorf("%q is not a device name: 1-64 letters, digits, - or _ (or '%s' alone, every device)", device, allDevices)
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
		return fmt.Errorf("waiting for the owner's approval: ask the owner to run device-access approve %s, then run this request again", requestID)
	}
	id, err := issuedIdentity(key, answer)
	if err != nil {
		return err
	}
	if err := recordIssued(store, id); err != nil {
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

// userFor is the user an order to the device goes out as (ARCHITECTURE.md, "Get a pass from the issuer"): the pass
// loadIdentity finds, renewed when due. A user logged in to the issuer who has no pass, or whose pass from the issuer
// (one with its renewal item) does not name the device, first gets a new pass by the rule (passByRule). A bundle is
// used as it is: DEVICE_ACCESS_BUNDLE, or one kept with `use`.
func userFor(store Store, iss *issuer, name, device string, out *output) (identity, error) {
	id, err := loadIdentity(store, name)
	if errors.Is(err, errNoUser) && iss != nil {
		loggedIn, loginErr := iss.loggedIn()
		if loginErr != nil {
			return id, loginErr
		}
		if !loggedIn {
			return id, errors.New("no pass yet, and not logged in to the issuer: run device-access login; then info and exec get a pass by your rule")
		}
		return passByRule(store, iss, name, "", device, out)
	}
	if err != nil {
		return id, err
	}
	if !names(id, device) && iss != nil {
		r, err := renewalOf(store, id)
		if err != nil {
			return id, err
		}
		loggedIn, err := iss.loggedIn()
		if err != nil {
			return id, err
		}
		if r != nil && loggedIn {
			return passByRule(store, iss, name, r.Agent, device, out)
		}
	}
	return renewIfDue(store, iss, id, out)
}

// names: the pass names the device.
func names(id identity, device string) bool {
	for _, host := range id.token.Hosts {
		if host.Name == device {
			return true
		}
	}
	return false
}

// passByRule gets a pass inside the user's rule without asking anyone (docs/issuer.md): GET /me says what the rule
// covers; when it covers the device, POST /pass asks for every device it covers now ("*" for a rule of every device),
// its kinds, for one day, on this machine's key of the agent; the pass is kept with its renewal item, as `request`
// keeps one, and becomes the default user. A rule that does not cover the device, or no rule, stops the command with
// what to run: nothing is asked, so nothing waits on the owner's list.
func passByRule(store Store, iss *issuer, name, agent, device string, out *output) (identity, error) {
	me, err := iss.me()
	if err != nil {
		return identity{}, fmt.Errorf("no pass of yours names %s, and the issuer did not say what your rule covers (%w); ask for one with device-access request %s --kinds info,exec", device, err, device)
	}
	byHand := fmt.Sprintf("device-access request %s --kinds info,exec (it waits for the owner's approval)", device)
	who := withoutControls(me.Email)
	if me.Rule == nil {
		return identity{}, fmt.Errorf("no pass of yours names %s, and %s has no rule in this group: ask the owner to run device-access member add %s, or ask for this device with %s", device, who, who, byHand)
	}
	rule := *me.Rule
	var registered []string
	for _, each := range me.Registered {
		registered = append(registered, each.Name)
	}
	if !rule.covers(device) {
		return identity{}, fmt.Errorf("no pass of yours names %s, and your rule covers only %s: ask for it with %s", device, withoutControls(devicesText(rule.Devices)), byHand)
	}
	if !slices.Contains(registered, device) {
		return identity{}, fmt.Errorf("the issuer has no device %s (it holds %s): check the name with device-access devices", device, withoutControls(strings.Join(registered, ",")))
	}
	devices := []string{allDevices}
	if !isAllDevices(rule.Devices) {
		devices = registered // the devices of the rule that the issuer holds now: a pass names registered devices only
	}
	key, err := requestKey(store, agent)
	if err != nil {
		return identity{}, err
	}
	unlock, err := lockRenewal(runOutLockPatience)
	if err != nil {
		return identity{}, err
	}
	defer unlock()
	// Look again under the lock: a command run at the same time may have got the pass meanwhile.
	if current, err := loadIdentity(store, name); err == nil && names(current, device) {
		return current, nil
	}
	asked := passRequest{SenderKey: wire.B64(key.Public().(ed25519.PublicKey)), Devices: devices, Kinds: rule.Kinds, Days: 1, Agent: agent}
	status, answer, err := iss.requestPass(asked)
	if err != nil {
		return identity{}, err
	}
	if status == http.StatusAccepted {
		return identity{}, fmt.Errorf("the issuer put the pass your rule covers up for the owner's approval (request %s): the rule changed meanwhile; run this command again",
			withoutControls(answer.RequestID))
	}
	id, err := issuedIdentity(key, answer)
	if err != nil {
		return identity{}, err
	}
	if err := recordIssued(store, id); err != nil {
		return identity{}, err
	}
	// The item first, as request writes it: a pass is never stored without the request that renews it.
	if err := writeJSON(store, renewalAccount(id.name), grantedRenewal(id.token.Jti, asked, answer.Via)); err != nil {
		return identity{}, err
	}
	if err := storePass(store, id); err != nil {
		return identity{}, err
	}
	if err := store.Write(defaultSenderAccount, id.name); err != nil {
		return identity{}, err
	}
	shown := make([]string, 0, len(id.token.Hosts))
	for _, host := range id.token.Hosts {
		shown = append(shown, host.Name)
	}
	out.say("device-access: got a pass of %s by your rule through the issuer: devices %s, kinds %s, valid until %s; it renews itself",
		id.name, strings.Join(shown, ","), strings.Join(id.token.Kinds, ","), passExpiry(id.token.Exp))
	if !names(id, device) {
		return id, fmt.Errorf("the pass the issuer granted by your rule does not name %s", device)
	}
	return id, nil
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
