package cli

// A pass from the issuer before an order (docs/issuer.md, "Renewal"): info and exec ask the issuer (GET /me) whether
// the pass is still good, and get a fresh pass by the member's current rule when it is not (revoked, it does not name
// the device, the device was paired again with a new node key), when half its life is gone, or when it ran out. The
// wire is unchanged: a fresh pass is one more POST /pass, and the old pass stays valid until its exp unless revoked.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	// renewRetryAfter: after a failed renewal of a pass that is still good, no command asks the issuer for a new one
	// within this time, so that an issuer that refuses (the cap of live passes) is not asked by every command. A pass
	// that cannot be used is replaced by every command: none can go on without a new one.
	renewRetryAfter = time.Hour
	// renewLockPatience: how long a command with a good pass waits while another command renews it; then it goes on
	// with the pass it has.
	renewLockPatience = 5 * time.Second
	// runOutLockPatience: how long a command whose pass cannot be used waits for that other command: as long as a
	// renewal can take, a session refresh and POST /pass, each within issuerTimeout.
	runOutLockPatience = 2*issuerTimeout + 10*time.Second
	renewalLockFile    = "renewal.lock" // in the config dir, for the Keychain and the file store alike
	// orderCheckTimeout: how long info and exec wait for GET /me before an order; when the issuer does not answer in
	// time, the order goes with the pass at hand, and one stderr line says so.
	orderCheckTimeout = 20 * time.Second
)

// errRenewalBusy: another command held the renewal lock for the whole patience.
var errRenewalBusy = errors.New("another device-access command holds the renewal lock")

// renewal is the store item renewal:<name>, next to sender:<name>: what the pass was asked for, which a fresh pass asks
// for again cut to the rule of the moment (byRule), and how the last renewal went. It applies to the pass of its sender
// key, not to one jti: a crash or a failed write between the item and the pass leaves a pair that still renews, while a
// bundle kept later with `use` has another key and is never renewed. Jti names the pass the item was written for. An
// item written before approvals were removed may hold "via" and "off": both are read as absent, so such a pass renews
// by the rule like any other.
type renewal struct {
	Jti       string   `json:"jti"`
	SenderKey string   `json:"sender_key"`
	Devices   []string `json:"devices"`
	Kinds     []string `json:"kinds"`
	Days      int      `json:"days"`
	Agent     string   `json:"agent,omitempty"`
	// Granted is when the pass came, in unix seconds of this machine's clock: a pass carries no issued-at.
	Granted  int64  `json:"granted"`
	FailedAt int64  `json:"failed_at,omitempty"` // unix seconds of the last renewal that failed
	Failure  string `json:"failure,omitempty"`   // what failed then
}

// newRenewal is the item of a pass the issuer just granted to this request.
func newRenewal(jti string, asked passRequest) renewal {
	return renewal{Jti: jti, SenderKey: asked.SenderKey, Devices: asked.Devices, Kinds: asked.Kinds, Days: asked.Days, Agent: asked.Agent,
		Granted: time.Now().Unix()}
}

// request is what the pass was asked for: its devices, kinds, days and agent, on the same key (getPass sets it).
func (r renewal) request() passRequest {
	return passRequest{Devices: r.Devices, Kinds: r.Kinds, Days: r.Days, Agent: r.Agent}
}

// renewFrom is the pass's half-life: the middle between its grant and its exp.
func (r renewal) renewFrom(exp float64) time.Time {
	return time.Unix(r.Granted+(int64(exp)-r.Granted)/2, 0)
}

// due: the pass is past its half-life or has run out, and it is not within renewRetryAfter of a failed try while
// it is still valid.
func (r renewal) due(exp float64, now time.Time) bool {
	switch {
	case now.Before(r.renewFrom(exp)):
		return false
	case ranOut(exp, now) || r.FailedAt == 0:
		return true
	}
	return now.Sub(time.Unix(r.FailedAt, 0)) >= renewRetryAfter
}

func ranOut(exp float64, now time.Time) bool { return !now.Before(time.Unix(int64(exp), 0)) }

// shownTime is a time as the commands print a pass's expiry, in UTC to the minute.
func shownTime(t time.Time) string { return passExpiry(float64(t.Unix())) }

// renewalOf is the renewal item of the user's pass, or nil: for a pass in DEVICE_ACCESS_BUNDLE (no store keeps a new
// one), for a pass without the item, and for a pass of another key (a bundle kept with `use`).
func renewalOf(store Store, id identity) (*renewal, error) {
	if os.Getenv(bundleEnv) != "" { // loadIdentity took the user from it
		return nil, nil
	}
	r, err := readJSON[renewal](store, renewalAccount(id.name))
	if err != nil {
		return nil, fmt.Errorf("the item %s in %s: %w; device-access request writes it again", renewalAccount(id.name), store.Where(), err)
	}
	if r.SenderKey == "" || r.SenderKey != id.token.SenderKey {
		return nil, nil
	}
	return &r, nil
}

// checkedPass is the pass from the issuer to send an order to the device with. GET /me (within orderCheckTimeout)
// answers which passes of the user are live and the node key of each device the rule covers: a pass that cannot carry
// the order (staleReason) or has run out is replaced by a fresh pass by the rule before the order, or the command fails
// naming why; one past half its life is replaced when the issuer grants a new one, and used as it is when it does not
// (recorded, not asked again within renewRetryAfter). Every command that replaces the pass takes the renewal lock and
// looks again, so that commands run at once ask the issuer once.
func checkedPass(store Store, iss *issuer, id identity, r renewal, device string, out *output) (identity, error) {
	loggedIn, err := iss.loggedIn()
	if err != nil {
		return id, err
	}
	if !loggedIn {
		return asItIs(id, "not logged in to the issuer: run device-access login", out)
	}
	me, err := iss.within(orderCheckTimeout).me()
	if err != nil {
		if !names(id, device) {
			return id, fmt.Errorf("no pass of yours names %s, and the issuer did not say what your rule covers: %w", device, err)
		}
		return asItIs(id, "GET /me failed: "+err.Error(), out)
	}
	why := staleReason(id, me, device)
	if why == "" && !r.due(id.token.Exp, time.Now()) {
		return id, nil
	}
	must := why != "" || ranOut(id.token.Exp, time.Now())
	patience := renewLockPatience
	if must {
		patience = runOutLockPatience
	}
	unlock, err := lockRenewal(patience)
	switch {
	case errors.Is(err, errRenewalBusy) && !must:
		return id, nil // the other command renews it; this one goes on with the good pass
	case err != nil:
		return id, err
	}
	defer unlock()
	// Look again under the lock: another command may have got a fresh pass, failed to, or `use` kept a bundle.
	current, err := loadIdentity(store, id.name)
	if err != nil {
		return id, err
	}
	cr, err := renewalOf(store, current)
	switch {
	case err != nil || cr == nil:
		return current, err // a bundle kept meanwhile: used as it is
	case current.token.Jti != id.token.Jti && names(current, device):
		return current, nil // a fresh pass another command got meanwhile
	case cr.Jti == r.Jti && cr.FailedAt != r.FailedAt && must:
		// Another command tried while this one waited and failed: its failure stands, the issuer is not asked twice.
		return current, cannotCarry(current, why, errors.New(cr.Failure))
	case !must && !cr.due(current.token.Exp, time.Now()):
		return current, nil // another command's failed try, recorded meanwhile
	}
	wanted := cr.request()
	if !names(current, device) {
		if err := coverErr(me, device); err != nil {
			return current, err
		}
		wanted.Devices = []string{allDevices}
	}
	fresh, err := passFor(store, iss, wanted, me)
	if err != nil {
		recorded, writeErr := failed(store, current, *cr, err)
		if writeErr != nil || must {
			return current, errors.Join(cannotCarry(current, why, err), writeErr)
		}
		return notRenewed(current, recorded, out)
	}
	if why == "" {
		why = "the old one was past half its life"
	}
	if fresh.name != current.name {
		// The rule's name changed (the owner removed and added the member again): the pass is kept under its own name.
		why += fmt.Sprintf("; the issuer names you %s now, not %s", fresh.name, current.name)
		if err := keepDefault(store, current.name, fresh.name); err != nil {
			return fresh, err
		}
	}
	sayGot(fresh, why, out)
	if !names(fresh, device) {
		return fresh, fmt.Errorf("the pass the issuer granted by your rule does not name %s", device)
	}
	return fresh, nil
}

// staleReason is why the pass cannot carry an order to the device, by what the issuer answered (GET /me), or "": the
// issuer no longer lists it as live (revoked: by the owner, by a narrowed rule, by member remove, by a logout), it does
// not name the device, or it names another node key for the device than the issuer holds (the device was removed and
// added again). An issuer deployed before GET /me answered `live` is not asked about the first.
func staleReason(id identity, me meAnswer, device string) string {
	if me.Live != nil && !slices.Contains(*me.Live, id.token.Jti) && !ranOut(id.token.Exp, time.Now()) {
		return "the issuer no longer lists it as live: it was revoked"
	}
	if !names(id, device) {
		return "it does not name " + device
	}
	for _, each := range me.Registered {
		if each.Name == device && each.NodeKey != hostKey(id, device) {
			return device + " was paired again: the issuer holds another node key for it"
		}
	}
	return ""
}

// asItIs is the pass when the issuer could not be asked: a valid one carries the order, and one stderr line says it was
// not checked; one that ran out stops the command, naming why.
func asItIs(id identity, why string, out *output) (identity, error) {
	if ranOut(id.token.Exp, time.Now()) {
		return id, fmt.Errorf("the pass of %s ran out at %s, and no new one came: %s", id.name, passExpiry(id.token.Exp), why)
	}
	out.say("device-access: the pass of %s was not checked with the issuer (%s); the order goes with it as it is, valid until %s",
		id.name, why, passExpiry(id.token.Exp))
	return id, nil
}

// keepDefault makes name the default user when old was.
func keepDefault(store Store, old, name string) error {
	current, _, err := store.Read(defaultSenderAccount)
	if err != nil || current != old {
		return err
	}
	return store.Write(defaultSenderAccount, name)
}

// failed records a renewal that failed in the item: a good pass is then not renewed again within renewRetryAfter, a
// command that waited for the lock meanwhile stops with this failure instead of asking again, and status shows it.
func failed(store Store, id identity, r renewal, cause error) (renewal, error) {
	r.FailedAt, r.Failure = time.Now().Unix(), printable(cause.Error())
	return r, writeJSON(store, renewalAccount(id.name), r)
}

// notRenewed says on stderr that the renewal of a good pass failed, and goes on with the pass.
func notRenewed(id identity, r renewal, out *output) (identity, error) {
	out.say("device-access: the pass of %s was not renewed (%s); it stays valid until %s, and the next try is after %s",
		id.name, r.Failure, passExpiry(id.token.Exp), shownTime(time.Unix(r.FailedAt, 0).Add(renewRetryAfter)))
	return id, nil
}

// cannotCarry is the error of a pass that cannot carry the order (why, or it ran out) when no new one came (cause).
func cannotCarry(id identity, why string, cause error) error {
	if why == "" {
		why = "it ran out at " + passExpiry(id.token.Exp)
	}
	return fmt.Errorf("the pass of %s cannot carry this order (%s), and the issuer gave no new one: %w; run device-access login if the issuer session is gone",
		id.name, why, cause)
}

// renewalStatus is status's line about the renewal of the user's pass, or "" when the pass does not renew itself.
func renewalStatus(store Store, id identity) (string, error) {
	r, err := renewalOf(store, id)
	if err != nil || r == nil {
		return "", err
	}
	line := "renews itself by your rule from " + shownTime(r.renewFrom(id.token.Exp)) +
		" (half its life); before each info or exec it is checked with the issuer and replaced when it was revoked or the device was paired again"
	if r.FailedAt == 0 {
		return line, nil
	}
	next := "the next try is after " + shownTime(time.Unix(r.FailedAt, 0).Add(renewRetryAfter))
	if ranOut(id.token.Exp, time.Now()) {
		next = "the next info or exec tries again"
	}
	return fmt.Sprintf("%s; the last try, at %s, failed: %s; %s", line, shownTime(time.Unix(r.FailedAt, 0)), r.Failure, next), nil
}

// lockRenewal takes the exclusive lock on <config dir>/renewal.lock (flock(2), LockFileEx on Windows: tryLockFile),
// which every command that stores a pass holds while it looks at the pass, gets a new one and stores it: info and exec,
// request, use and logout. It waits up to patience, then gives up with errRenewalBusy, saying to run the command
// again. The system drops the lock when the process ends, so a command that crashed leaves no lock behind.
func lockRenewal(patience time.Duration) (unlock func(), err error) {
	dir, err := configDir()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, renewalLockFile)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(patience)
	for {
		locked, err := tryLockFile(file)
		if err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("the renewal lock %s: %w", path, err)
		}
		if locked {
			return func() { _ = unlockFile(file); _ = file.Close() }, nil
		}
		if time.Now().After(deadline) {
			_ = file.Close()
			return nil, fmt.Errorf("%w (%s) for %v: run this command again once that one is done", errRenewalBusy, path, patience)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
