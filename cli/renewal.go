package cli

// The renewal of a pass that `request` got from the issuer (README "Passes from an issuer"): before info and exec send
// an order, a pass past half its life, or run out, is asked for again with the same request on the same key. The wire
// is unchanged: a renewal is one more POST /pass, and the old pass stays valid until its exp. A pass the issuer says it
// granted other than by rule (passAnswer.Via) never renews itself (grantedRenewal).

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	// renewRetryAfter: after a failed renewal of a pass that is still valid, no command asks the issuer for it again
	// within this time, so that an issuer that is down or paused is not called by every command. A pass that has run
	// out is tried by every command: none can go on without a new one.
	renewRetryAfter = time.Hour
	// renewLockPatience: how long a command with a valid pass waits while another command renews it; then it goes on
	// with the pass it has.
	renewLockPatience = 5 * time.Second
	// runOutLockPatience: how long a command whose pass has run out waits for that other command: as long as a
	// renewal can take, a session refresh and POST /pass, each within issuerTimeout.
	runOutLockPatience = 2*issuerTimeout + 10*time.Second
	renewalLockFile    = "renewal.lock" // in the config dir, for the Keychain and the file store alike
	maxFailureChars    = 300
)

// errRenewalBusy: another command held the renewal lock for the whole patience.
var errRenewalBusy = errors.New("another device-access command holds the renewal lock")

// renewal is the store item renewal:<name>, next to sender:<name>: the request that got that pass from the issuer,
// which a renewal sends again, and how its renewal went. It applies to the pass of its sender key, not to one jti:
// a crash or a failed write between the item and the pass leaves a pair that still renews, while a bundle kept later
// with `use` has another key and is never renewed. Jti names the pass the item was written for.
type renewal struct {
	Jti       string   `json:"jti"`
	SenderKey string   `json:"sender_key"`
	Devices   []string `json:"devices"`
	Kinds     []string `json:"kinds"`
	Days      int      `json:"days"`
	Agent     string   `json:"agent,omitempty"`
	// Granted is when the pass came, in unix seconds of this machine's clock: a pass carries no issued-at.
	Granted int64 `json:"granted"`
	// Via is how the issuer said it granted the pass (passAnswer.Via); "" when its answer did not say.
	Via      string `json:"via,omitempty"`
	FailedAt int64  `json:"failed_at,omitempty"` // unix seconds of the last renewal that failed
	Failure  string `json:"failure,omitempty"`   // what failed then
	// Off says why the pass does not renew itself and what to do; while it is set, nothing asks the issuer again.
	Off string `json:"off,omitempty"`
}

// grantedRenewal is the item of a pass the issuer just granted to this request, via how it said it granted it. Only
// a pass granted by rule renews itself, or one whose answer did not say (an issuer deployed before "via"): the issuer
// grants the same request by rule again. Any other pass has its renewal off from the start, so no command asks the
// issuer for it: asked again, a pass from an approval would wait as a new request on the owner's list.
func grantedRenewal(jti string, asked passRequest, via string) renewal {
	r := renewal{Jti: jti, SenderKey: asked.SenderKey, Devices: asked.Devices, Kinds: asked.Kinds, Days: asked.Days, Agent: asked.Agent,
		Granted: time.Now().Unix(), Via: via}
	switch via {
	case "rule", "":
	case "approval":
		r.Off = fmt.Sprintf("it came from the owner's approval, so the issuer will not grant it again by rule: when it runs out, run device-access request %s again, or ask the owner for a rule that covers it",
			r.requestText())
	default:
		r.Off = fmt.Sprintf("the issuer granted it via %q, which this device-access does not know: when it runs out, run device-access request %s again",
			via, r.requestText())
	}
	return r
}

// request is the POST /pass body that got the pass: the same key, devices, kinds, days and agent.
func (r renewal) request() passRequest {
	return passRequest{SenderKey: r.SenderKey, Devices: r.Devices, Kinds: r.Kinds, Days: r.Days, Agent: r.Agent}
}

// requestText is the arguments of the `request` that asks for the same pass by hand.
func (r renewal) requestText() string {
	text := fmt.Sprintf("%s --kinds %s --days %d", strings.Join(r.Devices, ","), strings.Join(r.Kinds, ","), r.Days)
	if r.Agent != "" {
		text += " --agent " + r.Agent
	}
	return text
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

// renewIfDue renews the user's pass before an order when it is due, and returns the pass to send the order with.
// Every command that finds the pass due takes the renewal lock and looks again, so that commands run at once send
// one request to the issuer, not one each.
func renewIfDue(store Store, iss *issuer, id identity, out *output) (identity, error) {
	r, err := renewalOf(store, id)
	if err != nil || r == nil {
		return id, err
	}
	if r.Off != "" {
		return renewalOff(id, *r, out)
	}
	if !r.due(id.token.Exp, time.Now()) {
		return id, nil
	}
	before := *r
	patience := renewLockPatience
	if ranOut(id.token.Exp, time.Now()) {
		patience = runOutLockPatience
	}
	unlock, err := lockRenewal(patience)
	switch {
	case errors.Is(err, errRenewalBusy) && ranOut(id.token.Exp, time.Now()):
		return id, fmt.Errorf("the pass of %s ran out at %s, and another device-access command has been renewing it for %v: run this command again",
			id.name, passExpiry(id.token.Exp), patience)
	case errors.Is(err, errRenewalBusy):
		return id, nil // the other command renews it; this one goes on with the valid pass
	case err != nil:
		// Not recorded: without the lock this command does not write the item, and the next one tries again.
		r.FailedAt, r.Failure = 0, shortFailure(err)
		return notRenewed(id, *r, out)
	}
	defer unlock()
	// Look again: while this command waited, another may have renewed the pass, turned its renewal off, or tried.
	current, err := loadIdentity(store, id.name)
	if err != nil {
		return id, err
	}
	r, err = renewalOf(store, current)
	switch {
	case err != nil || r == nil:
		return current, err
	case r.Off != "":
		return renewalOff(current, *r, out)
	case !r.due(current.token.Exp, time.Now()):
		return current, nil
	case r.Jti == before.Jti && r.FailedAt != before.FailedAt:
		return notRenewed(current, *r, out) // a run-out pass another command failed to renew while this one waited
	}
	return renew(store, iss, current, *r, out)
}

// renew sends the pass's request to the issuer again and keeps what comes back: the new pass (granted at once), the
// renewal turned off (it waits for the owner's approval, or names another user), or the failure.
func renew(store Store, iss *issuer, id identity, r renewal, out *output) (identity, error) {
	if iss == nil {
		return failed(store, id, r, needIssuer("renewing the pass"), out)
	}
	asked := r.request()
	status, answer, err := iss.requestPass(asked)
	if err != nil {
		return failed(store, id, r, err, out)
	}
	if status == http.StatusAccepted {
		// POST /pass outside the rule stores a pending request (supabase/migrations, issuer_request). Asked again, it
		// would stay queued, and it would replace any other pending request of the user: renewal stops here.
		requestID := withoutControls(answer.RequestID)
		r.Off = fmt.Sprintf("its renewal waits for the owner's approval (request %s): ask the owner to run device-access approve %s, then run device-access request %s",
			requestID, requestID, r.requestText())
		return turnedOff(store, id, r, out)
	}
	renewed, err := issuedIdentity(id.key, answer)
	if err != nil {
		return failed(store, id, r, err, out)
	}
	if renewed.name != id.name {
		r.Off = fmt.Sprintf("the issuer renewed it as the pass of %s (the owner renamed your rule): run device-access request %s to keep that one",
			renewed.name, r.requestText())
		return turnedOff(store, id, r, out)
	}
	// `use` stores a pass without the lock: one stored while the issuer answered stays, and the renewed pass is
	// dropped (it lives on the issuer until its exp).
	stored, err := loadIdentity(store, id.name)
	if err != nil || stored.token.Jti != id.token.Jti {
		return stored, err
	}
	// The item first, as request writes it: a pass is never stored without the request that renews it.
	if err := writeJSON(store, renewalAccount(renewed.name), grantedRenewal(renewed.token.Jti, asked, answer.Via)); err != nil {
		return id, err
	}
	if err := storePass(store, renewed); err != nil {
		return id, err
	}
	out.say("device-access: renewed the pass of %s through the issuer; the new pass %s is valid until %s",
		renewed.name, renewed.token.Jti, passExpiry(renewed.token.Exp))
	return renewed, nil
}

// failed records a renewal that failed, so that no command asks again for a valid pass within renewRetryAfter.
func failed(store Store, id identity, r renewal, cause error, out *output) (identity, error) {
	r.FailedAt, r.Failure = time.Now().Unix(), shortFailure(cause)
	if err := writeJSON(store, renewalAccount(id.name), r); err != nil {
		return id, err
	}
	return notRenewed(id, r, out)
}

// notRenewed says that the renewal failed and why: one line on stderr while the pass is valid, and the command goes on
// with it; the command's error once it has run out, with the commands that fix it.
func notRenewed(id identity, r renewal, out *output) (identity, error) {
	if ranOut(id.token.Exp, time.Now()) {
		return id, fmt.Errorf("the pass of %s ran out at %s and was not renewed: %s; run device-access login if the issuer session is gone, then device-access request %s",
			id.name, passExpiry(id.token.Exp), r.Failure, r.requestText())
	}
	next := ""
	if r.FailedAt != 0 {
		next = ", and the next try is after " + shownTime(time.Unix(r.FailedAt, 0).Add(renewRetryAfter))
	}
	out.say("device-access: the pass of %s was not renewed (%s); it stays valid until %s%s", id.name, r.Failure, passExpiry(id.token.Exp), next)
	return id, nil
}

// turnedOff records that the pass does not renew itself any more, and says so.
func turnedOff(store Store, id identity, r renewal, out *output) (identity, error) {
	if err := writeJSON(store, renewalAccount(id.name), r); err != nil {
		return id, err
	}
	return renewalOff(id, r, out)
}

// renewalOff says why the pass does not renew itself and what to do: the command's error once it has run out; while
// it is valid, one line on stderr on every command, except for a pass from the owner's approval, which is not a
// failure: only status says it.
func renewalOff(id identity, r renewal, out *output) (identity, error) {
	if ranOut(id.token.Exp, time.Now()) {
		return id, fmt.Errorf("the pass of %s ran out at %s and does not renew itself: %s", id.name, passExpiry(id.token.Exp), r.Off)
	}
	if r.Via != "approval" {
		out.say("device-access: the pass of %s does not renew itself: %s", id.name, r.Off)
	}
	return id, nil
}

// shortFailure is an error as the item keeps it: one line without control characters, at most maxFailureChars.
func shortFailure(err error) string {
	text := []rune(withoutControls(err.Error()))
	if len(text) > maxFailureChars {
		return string(text[:maxFailureChars]) + "..."
	}
	return string(text)
}

// renewalStatus is status's line about the renewal of the user's pass, or "" when the pass does not renew itself.
func renewalStatus(store Store, id identity) (string, error) {
	r, err := renewalOf(store, id)
	if err != nil || r == nil {
		return "", err
	}
	if r.Off != "" {
		return "does not renew itself: " + r.Off, nil
	}
	line := "renews itself from " + shownTime(r.renewFrom(id.token.Exp)) + " (half its life) with the same request to the issuer"
	if r.FailedAt == 0 {
		return line, nil
	}
	next := "the next try is after " + shownTime(time.Unix(r.FailedAt, 0).Add(renewRetryAfter))
	if ranOut(id.token.Exp, time.Now()) {
		next = "the next info or exec tries again"
	}
	return fmt.Sprintf("%s; the last try, at %s, failed: %s; %s", line, shownTime(time.Unix(r.FailedAt, 0)), r.Failure, next), nil
}

// lockRenewal takes the exclusive flock(2) on <config dir>/renewal.lock, which info and exec hold while they look at
// a pass, renew it and store the new one, and `request` while it asks for a pass and stores it. It waits up to
// patience, then gives up with errRenewalBusy. The kernel drops the lock when the file is closed or the process ends,
// so a command that crashed leaves no lock behind.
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
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = file.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = file.Close()
			return nil, fmt.Errorf("the renewal lock %s: %w", path, err)
		}
		if time.Now().After(deadline) {
			_ = file.Close()
			return nil, fmt.Errorf("%w %s for %v", errRenewalBusy, path, patience)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
