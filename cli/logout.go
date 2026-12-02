package cli

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// issuedPass is one entry of the store item issuer-passes: a pass the issuer granted to this machine's own key. A
// renewal leaves the old pass valid until its exp while sender:<name> holds only the new one, so this list is the only
// place on the machine that still names the old one.
type issuedPass struct {
	Exp int64  `json:"exp"` // the pass's exp, unix seconds
	Sub string `json:"sub"` // the user it names: the <name> of sender:<name>
}

// recordIssued adds a pass the issuer just granted to issuer-passes, with the pass from the issuer that sender:<name>
// holds now (the one the new pass replaces, which a store kept before issuer-passes existed does not list), and drops
// the entries that expired. getPass calls it under the renewal lock as soon as the pass is checked, before anything
// else is stored, so that logout knows every pass of this machine that counts against the user's cap, whether it was
// kept or not.
func recordIssued(store Store, id identity) error {
	held, err := readJSON[map[string]issuedPass](store, issuerPassesAccount)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	maps.DeleteFunc(held, func(_ string, pass issuedPass) bool { return pass.Exp <= now })
	replaced, fromIssuer, err := issuerPassOf(store, id.name)
	if err != nil {
		return err
	}
	if exp := int64(replaced.token.Exp); fromIssuer && exp > now {
		held[replaced.token.Jti] = issuedPass{Exp: exp, Sub: replaced.name}
	}
	held[id.token.Jti] = issuedPass{Exp: int64(id.token.Exp), Sub: id.name}
	return writeJSON(store, issuerPassesAccount, held)
}

// logout asks the issuer nothing: only the owner revokes, so the passes stay valid until they expire.
func logout(store Store, iss *issuer, out *output) error {
	unlock, err := lockRenewal(runOutLockPatience)
	if err != nil {
		return err
	}
	defer unlock()
	held, ours, listed, err := heldPasses(store)
	if err != nil {
		return err
	}
	if !listed && len(ours) > 0 {
		out.say("%s holds no %s, so a device-access that did not list its passes kept it: logout knows the passes of %s only; one such a version got under another name (request --agent) stays valid until its exp, and device-access status --sender <name> shows it",
			store.Where(), issuerPassesAccount, strings.Join(ours, ", "))
	}
	agents, err := requestAgents(store, ours)
	if err != nil {
		return err
	}
	if err := deletePasses(store, ours); err != nil {
		return err
	}
	keys, err := deleteRequestKeys(store, agents)
	if err != nil {
		return err
	}
	session, err := deleteHeld(store, issuerSessionAccount)
	if err != nil {
		return err
	}
	var deleted []string
	if len(ours) > 0 {
		deleted = append(deleted, "the passes of "+strings.Join(ours, ", "))
	}
	if len(keys) > 0 {
		deleted = append(deleted, strings.Join(keys, ", "))
	}
	if session {
		deleted = append(deleted, "the issuer session")
	}
	if len(deleted) == 0 {
		out.say("nothing to delete in %s", store.Where())
	} else {
		out.say("deleted from %s: %s", store.Where(), strings.Join(deleted, "; "))
	}
	if len(held) > 0 {
		var latest int64
		for _, pass := range held {
			latest = max(latest, pass.Exp)
		}
		out.say("the passes stay valid until %s; if a key leaked, ask the owner to revoke %s",
			passExpiry(float64(latest)), strings.Join(slices.Sorted(maps.Keys(held)), ", "))
	}
	if iss != nil && !iss.fromEnv {
		out.say("%s stays: device-access login logs in again", iss.source)
	}
	return nil
}

// deleteHeld deletes the item and says whether it was there, which Delete does not tell.
func deleteHeld(store Store, account string) (bool, error) {
	_, found, err := store.Read(account)
	if err != nil || !found {
		return false, err
	}
	return true, store.Delete(account)
}

// heldPasses is every live pass this machine got from the issuer, by jti: the unexpired entries of issuer-passes, and
// the pass in sender:<name> of each name there or in default-sender when it came from the issuer (issuerPassOf), which
// also covers the default user of a store a CLI before issuer-passes kept. ours is those names, sorted: the items
// logout deletes. listed: the store holds issuer-passes. No store lists its items, so a name in neither is not found.
func heldPasses(store Store) (held map[string]issuedPass, ours []string, listed bool, err error) {
	if _, listed, err = store.Read(issuerPassesAccount); err != nil {
		return nil, nil, false, err
	}
	if held, err = readJSON[map[string]issuedPass](store, issuerPassesAccount); err != nil {
		return nil, nil, false, err
	}
	now := time.Now().Unix()
	maps.DeleteFunc(held, func(_ string, pass issuedPass) bool { return pass.Exp <= now })
	names := map[string]bool{}
	for _, pass := range held {
		names[pass.Sub] = true
	}
	defaultName, found, err := store.Read(defaultSenderAccount)
	if err != nil {
		return nil, nil, false, err
	}
	if found {
		names[defaultName] = true
	}
	agents, err := readJSON[map[string]bool](store, requestAgentsAccount)
	if err != nil {
		return nil, nil, false, err
	}
	// issuer-passes drops a pass once it expires, so an agent's last pass is found by its name only.
	for name := range maps.Clone(names) {
		sub, _, _ := strings.Cut(name, "_")
		names[sub] = true
		for agent := range agents {
			names[sub+"_"+agent] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		id, fromIssuer, err := issuerPassOf(store, name)
		if err != nil {
			return nil, nil, false, err
		}
		if !fromIssuer {
			continue
		}
		ours = append(ours, name)
		if exp := int64(id.token.Exp); exp > now {
			held[id.token.Jti] = issuedPass{Exp: exp, Sub: name}
		}
	}
	return held, ours, listed, nil
}

// issuerPassOf is the pass in sender:<name> and whether it came from the issuer to this machine: its renewal item names
// its sender key, as renewalOf tells, read from the store whatever DEVICE_ACCESS_BUNDLE holds. A pass without that item
// (a bundle kept with `use`) is not read at all.
func issuerPassOf(store Store, name string) (identity, bool, error) {
	r, err := readJSON[renewal](store, renewalAccount(name))
	if err != nil || r.SenderKey == "" {
		return identity{}, false, err
	}
	stored, found, err := store.Read(senderAccount(name))
	if err != nil || !found {
		return identity{}, false, err
	}
	seed, pass, _ := strings.Cut(stored, ":")
	id, err := identityFrom(name, seed, pass, store.Where()+" item "+senderAccount(name))
	if err != nil {
		return identity{}, false, err
	}
	return id, id.token.SenderKey == r.SenderKey, nil
}

// deletePasses deletes the items of the passes logout found: sender:<name> and renewal:<name> of each
// name, default-sender when it names one of them, and last issuer-passes, so that a delete that fails before it leaves
// the list for the next logout.
func deletePasses(store Store, names []string) error {
	defaultName, _, err := store.Read(defaultSenderAccount)
	if err != nil {
		return err
	}
	var accounts []string
	for _, name := range names {
		accounts = append(accounts, senderAccount(name), renewalAccount(name))
	}
	if slices.Contains(names, defaultName) {
		accounts = append(accounts, defaultSenderAccount)
	}
	for _, account := range append(accounts, issuerPassesAccount) {
		if err := store.Delete(account); err != nil {
			return err
		}
	}
	return nil
}

// requestAgents adds the agents of the passes found, which a CLI before request-agents did not list, and stores the
// list before any delete: a logout that fails midway has deleted the renewal items they were found in.
func requestAgents(store Store, names []string) ([]string, error) {
	agents, err := readJSON[map[string]bool](store, requestAgentsAccount)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		r, err := readJSON[renewal](store, renewalAccount(name))
		if err != nil {
			return nil, err
		}
		if r.Agent != "" {
			agents[r.Agent] = true
		}
	}
	if len(agents) > 0 {
		if err := writeJSON(store, requestAgentsAccount, agents); err != nil {
			return nil, err
		}
	}
	return slices.Sorted(maps.Keys(agents)), nil
}

// deleteRequestKeys deletes request-agents last, so that a failed delete leaves the list for the next logout; it returns
// the keys that were there.
func deleteRequestKeys(store Store, agents []string) ([]string, error) {
	accounts := []string{requestKeyAccount("")}
	for _, agent := range agents {
		accounts = append(accounts, requestKeyAccount(agent))
	}
	var deleted []string
	for _, account := range accounts {
		held, err := deleteHeld(store, account)
		if err != nil {
			return nil, err
		}
		if held {
			deleted = append(deleted, account)
		}
	}
	return deleted, store.Delete(requestAgentsAccount)
}
