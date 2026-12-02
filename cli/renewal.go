package cli

// Renewal (docs/issuer.md): a fresh pass is one more POST /pass; the old one stays valid until its exp unless revoked.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/filelock"
)

const (
	// After a failed renewal of a good pass, wait this long, so a refusing issuer is not asked by every command.
	renewRetryAfter   = time.Hour
	renewLockPatience = 5 * time.Second
	// As long as a renewal can take: a session refresh and POST /pass, each within issuerTimeout.
	runOutLockPatience = 2*issuerTimeout + 10*time.Second
	renewalLockFile    = "renewal.lock"
	// When GET /me does not answer in time, the order goes with the pass at hand.
	orderCheckTimeout = 20 * time.Second
)

var errRenewalBusy = errors.New("another device-access command holds the renewal lock")

// renewal belongs to the sender key, not to one jti, so a crash between writing it and the pass still renews.
type renewal struct {
	Jti       string   `json:"jti"`
	SenderKey string   `json:"sender_key"`
	Devices   []string `json:"devices"`
	Kinds     []string `json:"kinds"`
	Days      int      `json:"days"`
	Agent     string   `json:"agent,omitempty"`
	// Granted is in unix seconds of this machine's clock: a pass carries no issued-at.
	Granted  int64  `json:"granted"`
	FailedAt int64  `json:"failed_at,omitempty"` // unix seconds
	Failure  string `json:"failure,omitempty"`
}

func newRenewal(jti string, asked passRequest) renewal {
	return renewal{Jti: jti, SenderKey: asked.SenderKey, Devices: asked.Devices, Kinds: asked.Kinds, Days: asked.Days, Agent: asked.Agent,
		Granted: time.Now().Unix()}
}

func (r renewal) request() passRequest {
	return passRequest{Devices: r.Devices, Kinds: r.Kinds, Days: r.Days, Agent: r.Agent}
}

func (r renewal) renewFrom(exp float64) time.Time {
	return time.Unix(r.Granted+(int64(exp)-r.Granted)/2, 0)
}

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

func shownTime(t time.Time) string { return passExpiry(float64(t.Unix())) }

// renewalOf is nil for a pass from DEVICE_ACCESS_BUNDLE (no store keeps a new one) or of another key.
func renewalOf(store Store, id identity) (*renewal, error) {
	if os.Getenv(bundleEnv) != "" {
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

// A command that replaces the pass takes the renewal lock and looks again, so concurrent commands ask the issuer once.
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
		return id, nil
	case err != nil:
		return id, err
	}
	defer unlock()
	current, err := loadIdentity(store, id.name)
	if err != nil {
		return id, err
	}
	cr, err := renewalOf(store, current)
	switch {
	case err != nil || cr == nil:
		return current, err
	case current.token.Jti != id.token.Jti && names(current, device):
		return current, nil
	case cr.Jti == r.Jti && cr.FailedAt != r.FailedAt && must:
		// Another command tried while this one waited and failed: its failure stands, the issuer is not asked twice.
		return current, cannotCarry(current, why, errors.New(cr.Failure))
	case !must && !cr.due(current.token.Exp, time.Now()):
		return current, nil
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

func asItIs(id identity, why string, out *output) (identity, error) {
	if ranOut(id.token.Exp, time.Now()) {
		return id, fmt.Errorf("the pass of %s ran out at %s, and no new one came: %s", id.name, passExpiry(id.token.Exp), why)
	}
	out.say("device-access: the pass of %s was not checked with the issuer (%s); the order goes with it as it is, valid until %s",
		id.name, why, passExpiry(id.token.Exp))
	return id, nil
}

func keepDefault(store Store, old, name string) error {
	current, _, err := store.Read(defaultSenderAccount)
	if err != nil || current != old {
		return err
	}
	return store.Write(defaultSenderAccount, name)
}

func failed(store Store, id identity, r renewal, cause error) (renewal, error) {
	r.FailedAt, r.Failure = time.Now().Unix(), printable(cause.Error())
	return r, writeJSON(store, renewalAccount(id.name), r)
}

func notRenewed(id identity, r renewal, out *output) (identity, error) {
	out.say("device-access: the pass of %s was not renewed (%s); it stays valid until %s, and the next try is after %s",
		id.name, r.Failure, passExpiry(id.token.Exp), shownTime(time.Unix(r.FailedAt, 0).Add(renewRetryAfter)))
	return id, nil
}

func cannotCarry(id identity, why string, cause error) error {
	if why == "" {
		why = "it ran out at " + passExpiry(id.token.Exp)
	}
	return fmt.Errorf("the pass of %s cannot carry this order (%s), and the issuer gave no new one: %w; run device-access login if the issuer session is gone",
		id.name, why, cause)
}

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

// The system drops the lock when the process ends, so a crashed command leaves no lock behind.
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
		locked, err := filelock.TryLock(file)
		if err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("the renewal lock %s: %w", path, err)
		}
		if locked {
			return func() { _ = filelock.Unlock(file); _ = file.Close() }, nil
		}
		if time.Now().After(deadline) {
			_ = file.Close()
			return nil, fmt.Errorf("%w (%s) for %v: run this command again once that one is done", errRenewalBusy, path, patience)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
