package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// A pass from the issuer comes only by the member's current rule (docs/design/supabase-issuer.md §3.12): info and exec
// get one by themselves (firstPass, checkedPass in renewal.go), and `request` gets one now, for an agent name or
// narrower than the rule. Nothing waits on the owner: a request outside the rule is refused with the `member add` that
// would widen it. getPass is the one way such a pass reaches the store.

// request gets a pass by the user's rule now, for this machine's own key of the agent (only its public key is sent),
// and keeps it as the default user, as `use` keeps a bundle. Its job beside info and exec: an agent name of its own
// (--agent: its own key and the name <sub>_<agent> on the devices) and a pass narrower than the rule (--kinds info, a
// device or two, fewer days). devices ["*"] asks for every device the rule covers that is registered now.
func request(iss *issuer, store Store, devices, kinds []string, days int, agent string, out *output) error {
	for _, device := range devices {
		if !wire.NamePattern.MatchString(device) && !isAllDevices(devices) {
			return fmt.Errorf("%q is not a device name: 1-64 letters, digits, - or _ (or '%s' alone, every device)", device, allDevices)
		}
	}
	if err := wire.CheckKinds(kinds); err != nil {
		return err
	}
	if len(devices) == 0 {
		return errors.New("give the devices: <device>,.. or '*'")
	}
	if err := checkDays(days); err != nil {
		return err
	}
	if agent != "" && !wire.AgentPattern.MatchString(agent) {
		return fmt.Errorf("--agent %q is not an agent name: 1-23 letters, digits or -", agent)
	}
	// The renewal lock before the issuer is asked: the pass and its item are then written while no other command
	// writes either, and a lock that cannot be taken costs no pass.
	unlock, err := lockRenewal(runOutLockPatience)
	if err != nil {
		return err
	}
	defer unlock()
	id, err := getPass(store, iss, passRequest{Devices: devices, Kinds: kinds, Days: days, Agent: agent})
	if err != nil {
		return err
	}
	if err := store.Write(defaultSenderAccount, id.name); err != nil {
		return err
	}
	out.say("stored the pass of %s in %s; it is the default user now: device-access status", id.name, store.Where())
	out.print(fmt.Sprintf("pass of %s: jti %s, expires %s", id.name, id.token.Jti, passExpiry(id.token.Exp)))
	return nil
}

// userFor is the user an order to the device goes out as (ARCHITECTURE.md, "Get a pass from the issuer"): the pass
// loadIdentity finds. A user logged in to the issuer who has no pass yet first gets one by the rule (firstPass); a pass
// from the issuer (one with its renewal item) is checked with the issuer before the order and replaced by a fresh pass
// by the rule when it is stale or due (checkedPass). A bundle is used as it is: DEVICE_ACCESS_BUNDLE, or one kept with
// `use`; so is every pass in the local mode. The GET /me answer comes back when userFor asked it, else nil.
func userFor(store Store, iss *issuer, name, device string, out *output) (identity, *meAnswer, error) {
	id, err := loadIdentity(store, name)
	if errors.Is(err, errNoUser) && iss != nil {
		loggedIn, loginErr := iss.loggedIn()
		if loginErr != nil {
			return id, nil, loginErr
		}
		if !loggedIn {
			return id, nil, errors.New("no pass yet, and not logged in to the issuer: run device-access login; then info and exec get a pass by your rule")
		}
		me, err := iss.me()
		if err != nil {
			return id, nil, fmt.Errorf("no pass yet, and the issuer did not say what your rule covers: %w", err)
		}
		id, err = firstPass(store, iss, device, me, out)
		return id, &me, err
	}
	if err != nil || iss == nil {
		return id, nil, err
	}
	r, err := renewalOf(store, id)
	if err != nil || r == nil {
		return id, nil, err
	}
	loggedIn, err := iss.loggedIn()
	if err != nil {
		return id, nil, err
	}
	if !loggedIn {
		id, err = asItIs(id, "not logged in to the issuer: run device-access login", out)
		return id, nil, err
	}
	me, err := iss.within(orderCheckTimeout).me()
	if err != nil {
		if !names(id, device) {
			return id, nil, fmt.Errorf("no pass of yours names %s, and the issuer did not say what your rule covers: %w", device, err)
		}
		id, err = asItIs(id, "GET /me failed: "+err.Error(), out)
		return id, nil, err
	}
	id, err = checkedPass(store, iss, id, *r, device, me, out)
	return id, &me, err
}

// names: the pass names the device.
func names(id identity, device string) bool { return hostKey(id, device) != "" }

// hostKey is the node key the pass names for the device, or "".
func hostKey(id identity, device string) string {
	for _, host := range id.token.Hosts {
		if host.Name == device {
			return host.Key
		}
	}
	return ""
}

// firstPass gets the first pass by the user's rule (docs/issuer.md, "Member" 2): me, GET /me, says what the rule
// covers; when it covers the device, a pass for every device it covers now ("*" for a rule of every device), its kinds,
// for one day, on this machine's key, kept with its renewal item, and the default user. A rule that does not cover the
// device, or no rule, stops the command with what to ask the owner for.
func firstPass(store Store, iss *issuer, device string, me meAnswer, out *output) (identity, error) {
	if err := coverErr(me, device); err != nil {
		return identity{}, err
	}
	unlock, err := lockRenewal(runOutLockPatience)
	if err != nil {
		return identity{}, err
	}
	defer unlock()
	// Look again under the lock: a command run at the same time may have got the pass meanwhile.
	if current, err := loadIdentity(store, ""); err == nil && names(current, device) {
		return current, nil
	}
	id, err := passFor(store, iss, passRequest{Devices: []string{allDevices}, Kinds: me.Rule.Kinds, Days: 1}, me)
	if err != nil {
		return id, err
	}
	if err := store.Write(defaultSenderAccount, id.name); err != nil {
		return id, err
	}
	sayGot(id, out)
	if !names(id, device) {
		return id, fmt.Errorf("the pass the issuer granted by your rule does not name %s", device)
	}
	return id, nil
}

// sayGot is the stderr line of the first pass got by the rule.
func sayGot(id identity, out *output) {
	shown := make([]string, 0, len(id.token.Hosts))
	for _, host := range id.token.Hosts {
		shown = append(shown, host.Name)
	}
	out.say("device-access: got a pass of %s by your rule: devices %s, kinds %s, valid until %s",
		id.name, strings.Join(shown, ","), strings.Join(id.token.Kinds, ","), passExpiry(id.token.Exp))
}

// sayRenewed is the stderr line of a pass replaced by a fresh one by the rule; old is the name of the pass replaced.
func sayRenewed(old string, fresh identity, out *output) {
	renamed := ""
	if fresh.name != old {
		renamed = ", now named " + fresh.name
	}
	out.say("device-access: renewed the pass of %s%s: valid until %s", old, renamed, passExpiry(fresh.token.Exp))
}

// coverErr is why no pass by the rule can name the device, or nil: no rule, a rule that does not cover it, or no device
// of that name registered. The member asks the owner, who widens the rule with member add: nothing waits.
func coverErr(me meAnswer, device string) error {
	who := withoutControls(me.Email)
	if me.Rule == nil {
		return fmt.Errorf("no pass of yours names %s, and %s has no rule in this group: ask the owner to run device-access member add %s", device, who, who)
	}
	rule := *me.Rule
	if !rule.covers(device) {
		return fmt.Errorf("no pass of yours names %s, and your rule covers only %s: a pass comes only from your rule, so ask the owner to widen it: %s",
			device, withoutControls(devicesText(rule.Devices)), widenCommand(who, rule, device))
	}
	registered := registeredNames(me)
	if !slices.Contains(registered, device) {
		return fmt.Errorf("the issuer has no device %s (it holds %s): check the name with device-access devices", device, withoutControls(strings.Join(registered, ",")))
	}
	return nil
}

// widenCommand is the member add that keeps the rule and adds the device: member add writes every field it is given or
// its default, so the command repeats the rest of the rule.
func widenCommand(email string, rule ruleAnswer, device string) string {
	command := fmt.Sprintf("device-access member add %s --devices %s --kinds %s --days %d", email,
		withoutControls(strings.Join(append(slices.Clone(rule.Devices), device), ",")), withoutControls(strings.Join(rule.Kinds, ",")), rule.MaxDays)
	if !rule.MayAddDevices {
		command += " --no-add"
	}
	return command
}

func registeredNames(me meAnswer) []string {
	registered := make([]string, 0, len(me.Registered))
	for _, each := range me.Registered {
		registered = append(registered, each.Name)
	}
	return registered
}

// byRule is wanted cut to what the rule covers now (GET /me): its devices that the issuer holds under the rule ("*"
// stays "*" for a rule of every device, else it is those devices), its kinds the rule allows, at most max_days. A rule
// narrowed since gives a narrower pass; one that covers none of the devices or kinds, or no rule, is the error.
func byRule(wanted passRequest, me meAnswer) (passRequest, error) {
	who := withoutControls(me.Email)
	if me.Rule == nil {
		return wanted, fmt.Errorf("%s has no rule in this group: ask the owner to run device-access member add %s", who, who)
	}
	rule := *me.Rule
	asked := passRequest{Agent: wanted.Agent, Days: max(1, min(wanted.Days, rule.MaxDays))}
	registered := registeredNames(me)
	switch {
	case isAllDevices(wanted.Devices) && isAllDevices(rule.Devices):
		asked.Devices = []string{allDevices}
	case isAllDevices(wanted.Devices):
		asked.Devices = registered
	default:
		for _, device := range wanted.Devices {
			if slices.Contains(registered, device) {
				asked.Devices = append(asked.Devices, device)
			}
		}
	}
	for _, kind := range wanted.Kinds {
		if slices.Contains(rule.Kinds, kind) {
			asked.Kinds = append(asked.Kinds, kind)
		}
	}
	if len(asked.Devices) == 0 || len(asked.Kinds) == 0 {
		return asked, fmt.Errorf("your rule now covers none of the devices %s or none of the kinds %s this pass had: ask the owner to widen it, or get another with device-access request",
			withoutControls(strings.Join(wanted.Devices, ",")), withoutControls(strings.Join(wanted.Kinds, ",")))
	}
	return asked, nil
}

// passFor gets a pass by the rule: wanted cut to the rule of the moment (byRule), then getPass.
func passFor(store Store, iss *issuer, wanted passRequest, me meAnswer) (identity, error) {
	asked, err := byRule(wanted, me)
	if err != nil {
		return identity{}, err
	}
	return getPass(store, iss, asked)
}

// getPass asks the issuer for the pass `asked` on this machine's key of asked.Agent and keeps it: listed in
// issuer-names and issuer-passes first (logout deletes it from then on), then its renewal item (a pass is never stored without the
// request that renews it), then the pass as sender:<name>. The one way a pass from the issuer reaches the store, for
// request, firstPass and checkedPass alike; the caller holds the renewal lock and makes it the default user or not.
func getPass(store Store, iss *issuer, asked passRequest) (identity, error) {
	key, err := requestKey(store, asked.Agent)
	if err != nil {
		return identity{}, err
	}
	asked.SenderKey = wire.B64(key.Public().(ed25519.PublicKey))
	answer, err := iss.requestPass(asked)
	if err != nil {
		return identity{}, err
	}
	id, err := issuedIdentity(key, answer)
	if err != nil {
		return identity{}, err
	}
	if err := recordIssued(store, id); err != nil {
		return identity{}, err
	}
	if err := writeJSON(store, renewalAccount(id.name), newRenewal(id.token.Jti, asked)); err != nil {
		return identity{}, err
	}
	return id, storePass(store, id)
}

// requestKey is the user's own key for the agent name: made on the first pass and kept in the store until logout, so
// that a fresh pass keeps the key.
func requestKey(store Store, agent string) (ed25519.PrivateKey, error) {
	if err := listAgent(store, agent); err != nil {
		return nil, err
	}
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

// listAgent lists the agent before its key is used: no store lists its items, and logout must find the key.
func listAgent(store Store, agent string) error {
	if agent == "" {
		return nil
	}
	listed, err := readJSON[map[string]bool](store, requestAgentsAccount)
	if err != nil || listed[agent] {
		return err
	}
	listed[agent] = true
	return writeJSON(store, requestAgentsAccount, listed)
}
