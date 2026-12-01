package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	inviteTTL = 24 * time.Hour
	day       = 24 * time.Hour
	// revokedKeptAfterExpiry: a revoked pass leaves the owner record a day after it expired; a node refuses it as
	// expired by then, also with a clock a day behind.
	revokedKeptAfterExpiry = day
	pollEvery              = 5 * time.Second
)

// downloadURL: a scheme, a host and a path, nothing a shell would read differently inside single quotes.
var (
	downloadURL = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%+/-]*)?$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// owner is the owner's side: his key and the stores it signs into. In issuer mode (issuer not nil) the issuer holds
// the owner key, the ledger of passes and the revocations: the local owner-key item is never read, and the passes and
// revocations items are never written; only `import` reads those two, once, to hand them to the issuer.
type owner struct {
	store  Store
	known  knownDevices
	board  *board
	out    *output
	issuer *issuer // nil in local mode
}

func (o *owner) key() (ed25519.PrivateKey, error) {
	seed, found, err := o.store.Read(ownerKeyAccount)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("no owner key in %s: run device-access init", o.store.Where())
	}
	return wire.Seed(seed)
}

// init makes the owner key; an existing one is never replaced.
func (o *owner) init() error {
	if o.issuer != nil {
		return fmt.Errorf("the owner key lives in the issuer (%s is set); init makes a local owner key only in the local mode", issuerEnv)
	}
	if _, found, err := o.store.Read(ownerKeyAccount); err != nil || found {
		if err != nil {
			return err
		}
		return fmt.Errorf("%s already holds an owner key; init never replaces one", o.store.Where())
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := o.store.Write(ownerKeyAccount, wire.B64(key.Seed())); err != nil {
		return err
	}
	o.out.say("owner key created in %s; public key %s; whoever can read it can sign passes", o.store.Where(), wire.B64(key.Public().(ed25519.PublicKey)))
	return nil
}

type addOptions struct {
	device      string
	downloadURL string
	sha256      string // "" when the owner gave none: then add reads the one of <downloadURL>.sha256
	kinds       []string
	relays      []string
	wait        time.Duration
}

// add makes a one-time invite for the device, publishes it sealed under a short code, prints the one line to paste on
// the device (given a sha256 of the download: the owner's, or the one beside the download) and the two short lines to
// type instead, and waits until the device's enrollment record and device record are on the board; then the device is
// pinned and ready. Without a sha256 it prints the two short lines alone and says why.
func (o *owner) add(opts addOptions) error {
	if !wire.NamePattern.MatchString(opts.device) {
		return fmt.Errorf("%q is not a name: 1-64 letters, digits, - or _", opts.device)
	}
	if !downloadURL.MatchString(opts.downloadURL) {
		return fmt.Errorf("the download URL %q is not http(s)://<host>[:<port>][/<path>]", opts.downloadURL)
	}
	if opts.sha256 != "" && !sha256Hex.MatchString(opts.sha256) {
		return fmt.Errorf("--sha256 %q is not 64 lowercase hex characters (shasum -a 256 of the file at the URL)", opts.sha256)
	}
	if err := wire.CheckKinds(opts.kinds); err != nil {
		return err
	}
	if err := wire.CheckURLs("--relays", opts.relays, "ws://", "wss://"); err != nil {
		return err
	}
	sum, noSum := opts.sha256, error(nil)
	if sum == "" {
		sum, noSum = fetchChecksum(opts.downloadURL)
	}
	if o.issuer == nil {
		if _, found, err := o.store.Read(ownerKeyAccount); err != nil {
			return err
		} else if !found {
			if err := o.init(); err != nil {
				return err
			}
		}
	}
	if err := o.clearCode(opts.device); err != nil {
		return err
	}
	blob, inviteKey, err := o.invite(opts)
	if err != nil {
		return err
	}
	code, err := o.publishCode(opts.device, blob)
	if err != nil {
		return err
	}
	if sum != "" {
		o.out.say("on %s, paste this one line (it needs curl, sha256sum and sudo):", opts.device)
		o.out.print(installLine(opts.downloadURL, sum, blob))
		o.out.say("or type these two short lines by hand (they need curl and sudo, and do not check the download):")
	} else {
		o.out.say("no one line to paste: %s; give --sha256 <hex of the download> for it", withoutControls(noSum.Error()))
		o.out.say("on %s, type these two lines (they need curl and sudo):", opts.device)
	}
	o.out.print("curl -fLo d " + opts.downloadURL)
	o.out.print(fmt.Sprintf("chmod +x d && sudo ./d join %s%s", code.code, o.gatewaysFlag()))
	ownerPub, err := o.publicKey()
	if err != nil {
		return err
	}
	o.out.say("the code works until %s joined, for %v at most; its join prints the owner key, which must be yours: %s; waiting up to %v for it to join",
		opts.device, inviteTTL, wire.B64(ownerPub), opts.wait)
	deadline := time.Now().Add(opts.wait)
	record, err := o.waitForEnrollment(opts.device, inviteKey, deadline, func() error { return o.watchCode(code) })
	if err != nil {
		return err
	}
	if err := o.pinAndUseUp(opts.device, record); err != nil {
		return err
	}
	device, err := o.waitForDeviceRecord(record.DeviceKey, deadline)
	if err != nil {
		return fmt.Errorf("%s joined and is pinned (node key %s), but %w", opts.device, record.DeviceKey, err)
	}
	o.out.say("%s is ready: node key %s, node %s, relays %s; give it to a user with: device-access pass <user> --devices %s",
		opts.device, record.DeviceKey, device.NodeVersion, strings.Join(device.Relays, ","), opts.device)
	return nil
}

// gatewaysFlag names the owner's gateways on the short line when they are not the ones compiled into the binary,
// where join reads the code's record.
func (o *owner) gatewaysFlag() string {
	if slices.Equal(o.board.client.Gateways, wire.PublicGateways) {
		return ""
	}
	return " --gateways " + strings.Join(o.board.client.Gateways, ",")
}

// publicKey is the owner's public key: the issuer's in issuer mode, else the local owner key's.
func (o *owner) publicKey() (ed25519.PublicKey, error) {
	if o.issuer != nil {
		return o.issuer.ownerKey()
	}
	key, err := o.key()
	if err != nil {
		return nil, err
	}
	return key.Public().(ed25519.PublicKey), nil
}

// invite stores the invite's public key and expiry and returns the signed invite and its public key. The invite key
// is made here in both modes; in issuer mode the issuer signs the invite (POST /sign-invite).
func (o *owner) invite(opts addOptions) (string, ed25519.PublicKey, error) {
	var ownerKey ed25519.PrivateKey // local mode only
	var ownerPub ed25519.PublicKey
	var err error
	if o.issuer != nil {
		ownerPub, err = o.issuer.ownerKey()
	} else if ownerKey, err = o.key(); err == nil {
		ownerPub = ownerKey.Public().(ed25519.PublicKey)
	}
	if err != nil {
		return "", nil, err
	}
	invitePub, invitePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	exp := time.Now().Add(inviteTTL).Unix()
	if err := o.store.Write(inviteAccount(opts.device), fmt.Sprintf("%s:%d", wire.B64(invitePub), exp)); err != nil {
		return "", nil, err
	}
	invite := wire.Invite{
		V: wire.Version, Typ: "invite", Name: opts.device, OwnerKey: wire.B64(ownerPub),
		InviteSeed: wire.B64(invitePriv.Seed()), Gateways: o.board.client.Gateways, Relays: opts.relays, Kinds: opts.kinds,
		Exp: float64(exp),
	}
	if o.issuer != nil {
		blob, err := o.issuer.signInvite(invite)
		return blob, invitePub, err
	}
	blob, err := wire.Sign(ownerKey, invite)
	return blob, invitePub, err
}

// installLine is the one line, for any POSIX shell (bash, zsh, dash). mktemp: a new 0600 file of the user's own, so no
// other local user can plant or swap the download between the sha256 check and sudo. A sha256 that does not match
// stops the && chain before chmod and sudo. printf is a shell builtin: the invite reaches join on stdin and never
// stands in a process's arguments (readable by every local user in /proc/<pid>/cmdline) or in sudo's log; sudo asks
// for the password on the terminal, not on stdin. curl -L follows a release host's redirect to its asset host. The
// URL and the invite sit in single quotes and hold no quote, $, ! or # (downloadURL; the invite is base64url).
func installLine(url, sha256, blob string) string {
	return fmt.Sprintf(`f=$(mktemp) && curl -fsSLo "$f" '%[1]s' && echo "%[2]s  $f" | sha256sum -c - && chmod +x "$f" && printf '%%s\n' '%[3]s' | sudo "$f" join - && rm -f "$f"`,
		url, sha256, blob)
}

// enroll pins a device whose `add` stopped waiting before it joined.
func (o *owner) enroll(device string) error {
	invitePub, err := o.openInvite(device)
	if err != nil {
		return err
	}
	record, err := o.enrollment(device, invitePub)
	if err != nil {
		return err
	}
	if err := o.pinAndUseUp(device, record); err != nil {
		return err
	}
	o.out.say("enrolled %s: node key %s; compare it with the key its join printed", device, record.DeviceKey)
	return nil
}

func (o *owner) openInvite(device string) (ed25519.PublicKey, error) {
	stored, found, err := o.store.Read(inviteAccount(device))
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("no open invite for %s: run device-access add %s", device, device)
	}
	keyText, expText, _ := strings.Cut(stored, ":")
	exp, err := strconv.ParseInt(expText, 10, 64)
	if err != nil || exp <= time.Now().Unix() {
		return nil, fmt.Errorf("the invite for %s expired; run device-access add %s again", device, device)
	}
	return wire.PublicKey(keyText)
}

var errNotJoined = errors.New("not joined yet")

// enrollment is the one enrollment record under the invite key. Records that name different devices are a failure:
// anyone who saw the install line holds the invite key until enroll, and could publish a record of his own.
func (o *owner) enrollment(device string, invitePub ed25519.PublicKey) (records.Enrollment, error) {
	packets, results := o.board.verified(invitePub)
	if len(packets) == 0 {
		return records.Enrollment{}, fmt.Errorf("%w: no gateway serves an enrollment record for %s (%s); run the line on the device; a record stays on the board about 2 hours, so after that run the same line again (it keeps the node key)",
			errNotJoined, device, pkarr.ResultsText(results))
	}
	var found []records.Enrollment
	for _, packet := range packets {
		record, err := records.ParseEnrollment(invitePub, packet)
		if err != nil {
			return records.Enrollment{}, fmt.Errorf("an enrollment record for %s is not one of contract v3: %w", device, err)
		}
		found = append(found, record)
	}
	for _, record := range found[1:] {
		if record.DeviceKey != found[0].DeviceKey || record.Name != found[0].Name {
			return records.Enrollment{}, fmt.Errorf("the gateways serve enrollment records under %s's invite for different devices (%s and %s): someone else used the invite; nothing was pinned; run add again and keep the line to yourself",
				device, found[0].DeviceKey, record.DeviceKey)
		}
	}
	if found[0].Name != device {
		return records.Enrollment{}, fmt.Errorf("the enrollment record under %s's invite names %q", device, found[0].Name)
	}
	return found[0], nil
}

// waitForEnrollment polls the gateways for the enrollment record; watch runs at every poll.
func (o *owner) waitForEnrollment(device string, invitePub ed25519.PublicKey, deadline time.Time, watch func() error) (records.Enrollment, error) {
	for {
		record, err := o.enrollment(device, invitePub)
		if !errors.Is(err, errNotJoined) {
			return record, err
		}
		if time.Now().After(deadline) {
			return record, fmt.Errorf("%s did not join in time; the invite stays valid for %v: once the device ran the lines, run device-access enroll %s", device, inviteTTL, device)
		}
		if err := watch(); err != nil {
			return record, err
		}
		time.Sleep(pollEvery)
	}
}

func (o *owner) waitForDeviceRecord(deviceKey string, deadline time.Time) (records.Device, error) {
	key, err := wire.PublicKey(deviceKey)
	if err != nil {
		return records.Device{}, err
	}
	for {
		packet, results, err := o.board.newest(key)
		if err != nil {
			return records.Device{}, err
		}
		if packet != nil {
			return records.ParseDevice(key, *packet)
		}
		if time.Now().After(deadline) {
			return records.Device{}, fmt.Errorf("its device record did not reach the board in time (%s); see journalctl -u device-access-node on it", pkarr.ResultsText(results))
		}
		time.Sleep(pollEvery)
	}
}

func (o *owner) pinAndUseUp(device string, record records.Enrollment) error {
	pins, err := o.known.pinned()
	if err != nil {
		return err
	}
	if pinned, ok := pins[device]; ok && pinned != record.DeviceKey {
		return fmt.Errorf("%s pins %s for %s, but the device that joined has %s; if it was reinstalled with --purge, compare the key its join printed and remove its line",
			o.known.path, pinned, device, record.DeviceKey)
	} else if !ok {
		if err := o.known.pin(device, record.DeviceKey); err != nil {
			return err
		}
	}
	// In issuer mode the pinned key goes to the issuer before the invite is used up, so that enroll can register it
	// again when this call fails.
	if o.issuer != nil {
		if err := o.issuer.registerDevice(device, record.DeviceKey); err != nil {
			return fmt.Errorf("%s is pinned (node key %s), but the issuer did not register it: %w; the invite is kept: run device-access enroll %s",
				device, record.DeviceKey, err, device)
		}
		o.out.say("registered %s in the issuer: node key %s", device, record.DeviceKey)
	}
	if err := o.store.Delete(inviteAccount(device)); err != nil {
		return err
	}
	return o.clearCode(device)
}

// pass makes a user's key pair and pass and returns the bundle; the owner keeps the pass id and expiry for revoke.
func (o *owner) pass(user string, devices, kinds []string, days int) (string, wire.Token, error) {
	if !wire.NamePattern.MatchString(user) {
		return "", wire.Token{}, fmt.Errorf("%q is not a name: 1-64 letters, digits, - or _", user)
	}
	if err := wire.CheckKinds(kinds); err != nil {
		return "", wire.Token{}, err
	}
	if days < 1 || len(devices) == 0 {
		return "", wire.Token{}, errors.New("give --devices and --days of at least 1")
	}
	if o.issuer != nil {
		return o.issuerPass(user, devices, kinds, days)
	}
	ownerKey, err := o.key()
	if err != nil {
		return "", wire.Token{}, err
	}
	pins, err := o.known.pinned()
	if err != nil {
		return "", wire.Token{}, err
	}
	token := wire.Token{V: wire.Version, Typ: "token", Sub: user, Kinds: kinds, Exp: float64(time.Now().Add(time.Duration(days) * day).Unix())}
	for _, device := range devices {
		key, ok := pins[device]
		if !ok {
			return "", wire.Token{}, fmt.Errorf("%s is not enrolled, so there is no device key to put in the pass; run device-access add %s", device, device)
		}
		token.Hosts = append(token.Hosts, wire.HostEntry{Name: device, Key: key})
	}
	senderPub, senderKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", wire.Token{}, err
	}
	token.SenderKey = wire.B64(senderPub)
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", wire.Token{}, err
	}
	token.Jti = hex.EncodeToString(jti)
	signed, err := wire.Sign(ownerKey, token)
	if err != nil {
		return "", wire.Token{}, err
	}
	if err := o.recordPass(token.Jti, token.Exp); err != nil {
		return "", wire.Token{}, err
	}
	return bundleText(user, wire.B64(senderKey.Seed()), signed), token, nil
}

// issuerPass makes the sender key here and has the issuer sign the pass as the owner (POST /pass with "sub": an
// admin's pass, no rule applies); the issuer keeps the ledger of passes and finds the devices' keys.
func (o *owner) issuerPass(user string, devices, kinds []string, days int) (string, wire.Token, error) {
	senderPub, senderKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", wire.Token{}, err
	}
	status, answer, err := o.issuer.requestPass(passRequest{SenderKey: wire.B64(senderPub), Devices: devices, Kinds: kinds, Days: days, Sub: user})
	if err != nil {
		return "", wire.Token{}, err
	}
	if status != http.StatusOK {
		return "", wire.Token{}, fmt.Errorf("the issuer put the pass of %s up for approval (request %s) instead of signing it: an owner's pass needs a login listed in the issuer's ISSUER_ADMINS", user, withoutControls(answer.RequestID))
	}
	id, err := issuedIdentity(senderKey, answer)
	if err != nil {
		return "", wire.Token{}, err
	}
	if id.name != user {
		return "", wire.Token{}, fmt.Errorf("the issuer signed a pass for %s, not for %s", id.name, user)
	}
	return bundleText(user, wire.B64(senderKey.Seed()), id.pass), id.token, nil
}

func (o *owner) recordPass(jti string, exp float64) error {
	passes, err := readJSON[map[string]float64](o.store, passesAccount)
	if err != nil {
		return err
	}
	passes[jti] = exp
	return writeJSON(o.store, passesAccount, current(passes))
}

// revocations is the owner record last published.
type revocations struct {
	RevSeq      int64              `json:"rev_seq"`
	TimestampUs uint64             `json:"timestamp_us"`
	Revoked     map[string]float64 `json:"revoked"`
}

// revoke adds the jti to the owner record, publishes it through every gateway and reads it back. The new state is
// stored before it is published: when no gateway takes it, the same revoke run again publishes it once more.
func (o *owner) revoke(jti string) error {
	if !wire.IDPattern.MatchString(jti) {
		return fmt.Errorf("%q is not a pass id (32 lowercase hex characters)", jti)
	}
	if o.issuer != nil {
		return o.issuerRevoke(jti)
	}
	ownerKey, err := o.key()
	if err != nil {
		return err
	}
	state, err := readJSON[revocations](o.store, revocationsAccount)
	if err != nil {
		return err
	}
	passes, err := readJSON[map[string]float64](o.store, passesAccount)
	if err != nil {
		return err
	}
	exp, known := state.Revoked[jti]
	if !known {
		if exp, known = passes[jti]; !known {
			return fmt.Errorf("%s is not a pass this owner granted, or it expired over a day ago (then every device refuses it as expired)", jti)
		}
	}
	pub := ownerKey.Public().(ed25519.PublicKey)
	if err := o.checkNoNewerOwnerRecord(pub, state.TimestampUs, jti); err != nil {
		return err
	}
	if state.Revoked == nil {
		state.Revoked = map[string]float64{}
	}
	state.Revoked[jti] = exp
	state.Revoked = current(state.Revoked)
	state.RevSeq++
	state.TimestampUs = max(uint64(time.Now().UnixMicro()), state.TimestampUs+1)
	jtis := make([]string, 0, len(state.Revoked))
	for revoked := range state.Revoked {
		jtis = append(jtis, revoked)
	}
	sort.Strings(jtis)
	entries := records.OwnerEntries(state.RevSeq, jtis)
	if _, err := pkarr.BuildRecord(pub, entries); err != nil {
		return fmt.Errorf("%d unexpired revoked passes do not fit one owner record (%w); nothing was stored", len(jtis), err)
	}
	if err := writeJSON(o.store, revocationsAccount, state); err != nil {
		return err
	}
	results, err := o.board.put(ownerKey, entries, state.TimestampUs)
	if err != nil {
		return err
	}
	if !pkarr.AnyOK(results) {
		return fmt.Errorf("no gateway took the owner record (%s); %s is stored: run device-access revoke %s again", pkarr.ResultsText(results), jti, jti)
	}
	packet, results, err := o.board.newest(pub)
	if err == nil && packet != nil {
		var record records.Owner
		if record, err = records.ParseOwner(pub, *packet); err == nil && (record.Timestamp != state.TimestampUs || record.RevSeq != state.RevSeq) {
			err = fmt.Errorf("the newest is rev_seq %d", record.RevSeq)
		}
	}
	if err != nil || packet == nil {
		return fmt.Errorf("after the write the gateways serve another owner record than rev_seq %d (%v; %s); it is stored: run device-access revoke %s again",
			state.RevSeq, err, pkarr.ResultsText(results), jti)
	}
	o.out.say("revoked %s; owner record rev_seq %d with %d unexpired revoked passes published; devices take it within 5 min. A device offline for more than about 2 hours, while no other device is online to re-announce the record, may miss it: run this revoke again when it is back", jti, state.RevSeq, len(jtis))
	return nil
}

// checkNoNewerOwnerRecord keeps the Mac from writing over an owner record it did not publish (§3.8.2, one writer of the
// owner record): before anything is stored or published, the newest owner record is read from every gateway and its
// signature checked with the owner key, as the read-back after the write does, and it is taken together with the
// highest timestamp verified under the owner key before (board-timestamps.json). One newer than the Mac's last state
// was published by another writer, the issuer after the move: a record built from the Mac's state alone would carry a
// higher timestamp and drop every pass that writer revoked. A board older than seen before is left to the read-back,
// as before this check; a board that serves no owner record and none seen before lets the write go. A read no gateway
// answered stops the revoke before anything is stored: a state stored then would be the last state the next try
// compares with, above the other writer's record, and that try would publish over it.
func (o *owner) checkNoNewerOwnerRecord(pub ed25519.PublicKey, last uint64, jti string) error {
	highest, answered, results, err := o.board.highest(pub)
	if err != nil {
		return fmt.Errorf("before the write: %w; nothing was stored or published", err)
	}
	if !answered {
		return fmt.Errorf("before the write no gateway answered the read of the owner record (%s); nothing was stored or published: run device-access revoke %s again",
			pkarr.ResultsText(results), jti)
	}
	if highest > last {
		return fmt.Errorf("the board holds an owner record this Mac did not publish (timestamp %d): revoke through the issuer", highest)
	}
	return nil
}

// importLedger sends this Mac's ledger to the issuer (POST /import, §3.8.5): the owner-record state and revoked passes
// of the revocations item and the granted passes of the passes item, so that the issuer publishes above the Mac's
// record and can revoke the Mac's passes. The owner key is never read. An exp is sent in whole seconds, rounded up: the
// Python CLI of 16b7710 kept fractions, and a revoked pass then stays listed no shorter than the Mac listed it.
func (o *owner) importLedger() error {
	passes, err := readJSON[map[string]float64](o.store, passesAccount)
	if err != nil {
		return err
	}
	state, err := readJSON[revocations](o.store, revocationsAccount)
	if err != nil {
		return err
	}
	if len(passes) == 0 && len(state.Revoked) == 0 && state.TimestampUs == 0 {
		return fmt.Errorf("%s holds no %s and no %s: nothing to import; run import on the Mac that held the owner key, with its store", o.store.Where(), passesAccount, revocationsAccount)
	}
	body := importBody{RevSeq: state.RevSeq, TimestampUs: state.TimestampUs, Revoked: wholeSeconds(state.Revoked), Passes: wholeSeconds(passes)}
	answer, err := o.issuer.importLedger(body)
	if err != nil {
		return err
	}
	o.out.print(answer)
	o.out.say("sent %d passes and %d revoked passes of owner record rev_seq %d (timestamp %d) from %s; the line above is the issuer's answer",
		len(body.Passes), len(body.Revoked), body.RevSeq, body.TimestampUs, o.store.Where())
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

// issuerRevoke has the issuer revoke the pass (the owner any pass, a user his own) and publish the owner record, and
// prints what each gateway answered.
func (o *owner) issuerRevoke(jti string) error {
	status, answer, err := o.issuer.revoke(jti)
	if err != nil {
		return err
	}
	for _, result := range answer.Results { // the issuer's text, cleaned as errorText cleans it
		o.out.print(fmt.Sprintf("%s  %s  %s", withoutControls(result.Gateway), withoutControls(fmt.Sprint(result.Status)), withoutControls(result.Detail)))
	}
	if status == http.StatusBadGateway {
		if answer.Error == "" {
			return fmt.Errorf("the issuer answered 502 to POST /revoke without saying why; rev_seq %d is stored: run device-access revoke %s again", answer.RevSeq, jti)
		}
		return fmt.Errorf("the issuer: %s", withoutControls(answer.Error))
	}
	o.out.say("revoked %s; the issuer published owner record rev_seq %d; devices take it within 5 min. A device offline for more than about 2 hours, while no other device is online to re-announce the record, may miss it: run this revoke again when it is back", jti, answer.RevSeq)
	return nil
}

// devices lists the enrolled devices with their board records.
func (o *owner) devices() error {
	pins, err := o.known.pinned()
	if err != nil {
		return err
	}
	if len(pins) == 0 {
		o.out.print(fmt.Sprintf("no device enrolled (%s)", o.known.path))
	}
	for _, name := range sortedKeys(pins) {
		o.out.print(fmt.Sprintf("%s  node key %s  %s", name, pins[name], deviceState(o.board, pins[name])))
	}
	return nil
}

// current drops the passes that expired more than revokedKeptAfterExpiry ago.
func current(passes map[string]float64) map[string]float64 {
	cutoff := float64(time.Now().Add(-revokedKeptAfterExpiry).Unix())
	kept := map[string]float64{}
	for jti, exp := range passes {
		if exp > cutoff {
			kept[jti] = exp
		}
	}
	return kept
}

func readJSON[T any](store Store, account string) (T, error) {
	var value T
	text, found, err := store.Read(account)
	if err != nil || !found {
		if err == nil {
			err = json.Unmarshal([]byte("{}"), &value)
		}
		return value, err
	}
	raw, err := wire.Unb64(text)
	if err != nil {
		return value, fmt.Errorf("%s in %s is not b64 JSON: %w", account, store.Where(), err)
	}
	return value, json.Unmarshal(raw, &value)
}

func writeJSON(store Store, account string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return store.Write(account, wire.B64(raw))
}
