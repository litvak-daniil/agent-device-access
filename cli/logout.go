package cli

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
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
// the entries that expired. request, passByRule and renew call it under the renewal lock as soon as the pass is
// checked, before anything else is stored, so that logout knows every pass of this machine that counts against the
// user's cap, whether it was kept or not.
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

// logout ends this machine's part in the group (docs/issuer.md, "Logout"). Under the renewal lock it revokes every live
// pass this machine got from the issuer (heldPasses) with POST /revoke, as a user revokes their own, so that their
// places under the cap of live passes per user are free at once; then it deletes those passes' items (deletePasses) and
// the session login kept. A pass the issuer did not revoke (it is down, it erred, the users' share of the owner record
// is full, or it had revoked that pass before and the list is over the users' share) is deleted here all the same, and
// logout ends with an error naming its jti and until when it stays valid; a failed delete is added to that error, not
// put in its place. The request keys stay: they hold no pass, and a request that waits for the owner's approval still
// gets its pass for the same key. Supabase Auth keeps the session valid until its tokens expire; a kept sign-in link
// stays, so that login works again without it.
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
	var live []string // "<jti> of <name>, valid until <time>: <why the issuer did not revoke it>"
	for _, jti := range slices.Sorted(maps.Keys(held)) {
		pass := held[jti]
		until := passExpiry(float64(pass.Exp))
		if err := revokeHeld(iss, jti); err != nil {
			live = append(live, fmt.Sprintf("%s of %s, valid until %s: %s", jti, pass.Sub, until, withoutControls(err.Error())))
			continue
		}
		out.say("revoked %s, a pass of %s this machine held (valid until %s); devices refuse it within 5 min", jti, pass.Sub, until)
	}
	var notRevoked error
	if len(live) > 0 {
		notRevoked = fmt.Errorf("the issuer did not revoke these passes this machine held, so each stays valid until the time named unless it was revoked before: %s; revoke each with device-access revoke <jti> from a machine logged in to the issuer",
			strings.Join(live, "; "))
	}
	if err := deletePasses(store, ours); err != nil {
		return errors.Join(notRevoked, err)
	}
	if len(ours) > 0 {
		out.say("deleted the passes of %s from %s", strings.Join(ours, ", "), store.Where())
	}
	if err := store.Delete(issuerSessionAccount); err != nil {
		return errors.Join(notRevoked, err)
	}
	out.say("deleted the issuer session from %s (Supabase Auth ends it only when its tokens expire)", store.Where())
	if iss != nil && !iss.fromEnv {
		out.say("the sign-in link stays (%s): device-access login logs in again; delete that file to forget the group", iss.source)
	}
	return notRevoked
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

// revokeHeld revokes one pass of this machine through the issuer (POST /revoke, a user's own pass). A 502 means the
// issuer stored the revocation but no gateway took the owner record or none serves it back: devices do not know it yet,
// so the pass stays live until the same revoke publishes it.
func revokeHeld(iss *issuer, jti string) error {
	if iss == nil {
		return needIssuer("revoking a pass")
	}
	status, answer, err := iss.revoke(jti)
	if err != nil {
		return err
	}
	if status == http.StatusBadGateway {
		why := answer.Error
		if why == "" {
			why = "it answered 502 without saying why"
		}
		return fmt.Errorf("the issuer stored the revocation but did not publish it: %s", why)
	}
	return nil
}

// deletePasses deletes the items of the passes logout revoked or tried to: sender:<name> and renewal:<name> of each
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
