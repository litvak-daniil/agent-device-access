package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"regexp"
	"slices"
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
	// maxPassDays: the longest pass, in both modes and for a member's rule: the issuer's MAX_DAYS
	// (supabase/functions/issuer/lib.ts). A local pass that ends further away would block `import`, which takes an
	// exp at most 31 days ahead.
	maxPassDays = 30
	// revokeTakesEffect: what a revoke says once the owner record that lists the pass is published, in both modes.
	revokeTakesEffect = "devices take it within 5 min. A device offline for more than about 2 hours, while no other device is online to re-announce the record, may miss it: run this revoke again when it is back"
)

// checkDays: --days is a whole number from 1 to maxPassDays.
func checkDays(days int) error {
	if days < 1 || days > maxPassDays {
		return fmt.Errorf("--days %d is not a whole number from 1 to %d", days, maxPassDays)
	}
	return nil
}

// downloadURL: a scheme, a host and a path, nothing a shell would read differently inside single quotes.
var (
	downloadURL = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%+/-]*)?$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// owner runs the owner's commands. The open invites, the short codes and the enrolled devices are on this machine in
// both modes; what depends on where the owner key lives is the mode's.
type owner struct {
	store Store
	known knownDevices
	board *board
	out   *output
	mode  ownerMode
	iss   *issuer // nil in the local mode; devices reads the issuer through it
}

// ownerMode is what the owner's commands do differently where the owner key lives: on this machine (localMode,
// owner_local.go) or in the issuer (issuerMode, owner_issuer.go).
type ownerMode interface {
	// init is the command init: the local mode makes the owner key, the issuer mode refuses.
	init() error
	// ensureKey makes the owner key when there is none, before add's first invite.
	ensureKey() error
	publicKey() (ed25519.PublicKey, error)
	signInvite(invite wire.Invite) (string, error)
	// registerDevice runs once add or enroll pinned the device, before the invite is used up.
	registerDevice(device, nodeKey string) error
	// signPass signs the user's pass for the sender key made here.
	signPass(user string, sender ed25519.PrivateKey, devices, kinds []string, days int) (string, wire.Token, error)
	// revoke revokes a checked pass id and publishes the owner record that lists it.
	revoke(jti string) error
	// removeDevice takes the device off the list passes are signed for; pinned: this machine's known_devices has it.
	removeDevice(device string, pinned bool) error
}

// openOwner is the one place that chooses the owner's mode: e.iss is openIssuer's client, nil in the local mode (no
// DEVICE_ACCESS_ISSUER and no kept sign-in link).
func openOwner(e *env) *owner {
	o := &owner{store: e.store, known: e.known, board: e.board, out: e.out, iss: e.iss}
	if e.iss == nil {
		o.mode = &localMode{store: e.store, known: e.known, board: e.board, out: e.out}
	} else {
		o.mode = &issuerMode{issuer: e.iss, out: e.out}
	}
	return o
}

// The owner's commands (on his Mac). member is in member.go.

// runInit takes no arguments and ignores any it is given.
func runInit(e *env, _ []string) error { return openOwner(e).mode.init() }

func runEnroll(e *env, args []string) error {
	device, _, err := positional(args, flag.NewFlagSet("enroll", flag.ContinueOnError))
	if err != nil {
		return err
	}
	return openOwner(e).enroll(device)
}

func runRevoke(e *env, args []string) error {
	jti, _, err := positional(args, flag.NewFlagSet("revoke", flag.ContinueOnError))
	if err != nil {
		return err
	}
	return openOwner(e).revoke(jti)
}

func runDevices(e *env, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	return openOwner(e).devices()
}

func runRemove(e *env, args []string) error {
	device, rest, err := positional(args, flag.NewFlagSet("remove", flag.ContinueOnError))
	if err != nil || len(rest) > 0 {
		return errUsage
	}
	return openOwner(e).remove(device)
}

func runLink(e *env, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	return printLink(e.iss, e.out)
}

func runImport(e *env, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	if e.iss == nil {
		return needIssuer("import")
	}
	return importLedger(e.iss, e.store, e.out)
}

func runAdd(e *env, args []string) error {
	flags := flag.NewFlagSet("add", flag.ContinueOnError)
	osName := flags.String("os", "linux", "")
	arch := flags.String("arch", "", "")
	url := flags.String("download-url", "", "")
	sum := flags.String("sha256", "", "")
	kinds := flags.String("kinds", "info,exec", "")
	relayList := flags.String("relays", strings.Join(relays(), ","), "")
	wait := flags.Duration("wait", 10*time.Minute, "")
	device, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 {
		return errUsage
	}
	target, err := findDeviceOS(*osName)
	if err != nil {
		return err
	}
	if *arch != "" && *url != "" {
		return errors.New("give --arch or --download-url, not both")
	}
	if *arch != "" && !slices.Contains(target.archNames(), *arch) {
		return fmt.Errorf("--arch %q is not one of the release's for %s: %s", *arch, target.name, strings.Join(target.archNames(), ", "))
	}
	if *sum != "" && *arch == "" && *url == "" {
		return errors.New("--sha256 is the sha256 of one file: give it with --arch or --download-url")
	}
	return openOwner(e).add(addOptions{device: device, os: target, arch: *arch, downloadURL: *url, sha256: *sum,
		kinds: wire.CommaList(*kinds), relays: wire.CommaList(*relayList), wait: *wait})
}

func runPass(e *env, args []string) error {
	flags := flag.NewFlagSet("pass", flag.ContinueOnError)
	devices := flags.String("devices", "", "")
	kinds := flags.String("kinds", "info,exec", "")
	days := flags.Int("days", 7, "")
	user, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 || *devices == "" {
		return errUsage
	}
	bundle, token, err := openOwner(e).pass(user, wire.CommaList(*devices), wire.CommaList(*kinds), *days)
	if err != nil {
		return err
	}
	e.out.print(bundle)
	e.out.say(`the line above is the bundle of %[1]s: a secret like an API key. Whoever holds it can run %[2]s on %[3]s until %[4]s.
Give it to the user or agent as a secret, then either
  export %[5]s=<bundle>          (an agent's environment or a cloud secret)
  device-access use <bundle>     (keeps it in that machine's store)
Revoke it with: device-access revoke %[6]s`,
		user, strings.Join(token.Kinds, ","), *devices, passExpiry(token.Exp), bundleEnv, token.Jti)
	return nil
}

type addOptions struct {
	device      string
	os          deviceOS
	arch        string // "": every arch of the release, the one line picks; or one, as --download-url
	downloadURL string // "": the release's
	sha256      string // "" when the owner gave none: then add reads the one of <download URL>.sha256
	kinds       []string
	relays      []string
	wait        time.Duration
}

// downloads are the binaries the one line may fetch: the one of --download-url or --arch, or else every one of the
// release for the OS; and the URL of the two short lines.
func (opts addOptions) downloads() ([]download, string) {
	if opts.downloadURL != "" {
		return []download{{url: opts.downloadURL, sha256: opts.sha256}}, opts.downloadURL
	}
	if opts.arch != "" {
		url := releaseDownload(opts.os, opts.arch)
		return []download{{url: url, sha256: opts.sha256}}, url
	}
	downloads := make([]download, 0, len(opts.os.archs))
	for _, arch := range opts.os.archs {
		downloads = append(downloads, download{url: releaseDownload(opts.os, arch.name), machines: arch.machines})
	}
	return downloads, downloads[0].url
}

// readChecksums fills in the sha256 the owner did not give from <download URL>.sha256; the first that cannot be read
// is the error.
func readChecksums(downloads []download) error {
	for i := range downloads {
		if downloads[i].sha256 != "" {
			continue
		}
		sum, err := fetchChecksum(downloads[i].url)
		if err != nil {
			return err
		}
		downloads[i].sha256 = sum
	}
	return nil
}

// add makes a one-time invite for the device, publishes it sealed under a short code, prints the one line to paste on
// the device for its OS (given a sha256 of each download: the owner's, or the one beside it) and the two short lines
// to type instead, and waits until the device's enrollment record and device record are on the board; then the
// device is pinned and ready. Without every sha256 it prints the two short lines alone and says why.
func (o *owner) add(opts addOptions) error {
	if !wire.NamePattern.MatchString(opts.device) {
		return fmt.Errorf("%q is not a name: 1-64 letters, digits, - or _", opts.device)
	}
	if opts.downloadURL != "" && !downloadURL.MatchString(opts.downloadURL) {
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
	downloads, shortURL := opts.downloads()
	noSum := readChecksums(downloads)
	if err := o.mode.ensureKey(); err != nil {
		return err
	}
	if err := o.clearCode(opts.device); err != nil {
		return err
	}
	ownerPub, err := o.mode.publicKey()
	if err != nil {
		return err
	}
	blob, inviteKey, err := o.invite(opts, ownerPub)
	if err != nil {
		return err
	}
	code, err := o.publishCode(opts.device, blob)
	if err != nil {
		return err
	}
	if o.iss != nil {
		// The kept sign-in link makes every owner command go to its group's issuer: say which one this device will trust.
		o.out.say("this device will trust the owner key %s of %s: a pass works on it only when that issuer signed it", wire.B64(ownerPub), o.iss.identityText())
	}
	osName := opts.os.name
	which := ""
	if opts.downloadURL == "" && opts.arch == "" {
		archs := opts.os.archNames()
		which = fmt.Sprintf("they download the %s binary: add --arch %s prints them for another", archs[0], strings.Join(archs[1:], "|"))
	}
	if noSum == nil {
		o.out.say("on %s, %s:", opts.device, pasteWhere(osName))
		o.out.print(oneLine(osName, downloads, blob))
		o.out.say("or type these two short lines by hand%s:", shortWhere(osName, true, which))
	} else {
		o.out.say("no one line to paste: %s; give --sha256 <hex of the download> with --arch or --download-url for it", withoutControls(noSum.Error()))
		o.out.say("on %s, type these two lines%s:", opts.device, shortWhere(osName, false, which))
	}
	for _, line := range shortLines(osName, shortURL, code.code.String(), o.codeGateways()) {
		o.out.print(line)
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
	next := "give it to a user with: device-access pass <user> --devices " + opts.device
	if o.iss != nil {
		next = "a member whose rule covers every device reaches it now: device-access exec " + opts.device + " -- uname -a"
	}
	o.out.say("%s is ready: node key %s, node %s, relays %s; %s",
		opts.device, record.DeviceKey, device.NodeVersion, strings.Join(device.Relays, ","), next)
	return nil
}

// codeGateways are the owner's gateways for the short line, where join reads the code's record, when they are not the
// ones compiled into the binary; "" when they are.
func (o *owner) codeGateways() string {
	if slices.Equal(o.board.client.Gateways, wire.PublicGateways) {
		return ""
	}
	return strings.Join(o.board.client.Gateways, ",")
}

// invite stores the invite's public key and expiry and returns the invite the mode signed and its public key. The
// invite key is made here in both modes.
func (o *owner) invite(opts addOptions, ownerPub ed25519.PublicKey) (string, ed25519.PublicKey, error) {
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
	blob, err := o.mode.signInvite(invite)
	return blob, invitePub, err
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
			return records.Device{}, fmt.Errorf("its device record did not reach the board in time (%s); see what device-access check says on it", pkarr.ResultsText(results))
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
	if err := o.mode.registerDevice(device, record.DeviceKey); err != nil {
		return err
	}
	if err := o.store.Delete(inviteAccount(device)); err != nil {
		return err
	}
	return o.clearCode(device)
}

// pass makes a user's key pair here, in both modes, has the mode sign the user's pass for it and returns the bundle.
func (o *owner) pass(user string, devices, kinds []string, days int) (string, wire.Token, error) {
	if !wire.NamePattern.MatchString(user) {
		return "", wire.Token{}, fmt.Errorf("%q is not a name: 1-64 letters, digits, - or _", user)
	}
	if err := wire.CheckKinds(kinds); err != nil {
		return "", wire.Token{}, err
	}
	if len(devices) == 0 {
		return "", wire.Token{}, errors.New("give --devices")
	}
	if err := checkDays(days); err != nil {
		return "", wire.Token{}, err
	}
	_, senderKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", wire.Token{}, err
	}
	signed, token, err := o.mode.signPass(user, senderKey, devices, kinds, days)
	if err != nil {
		return "", wire.Token{}, err
	}
	return bundleText(user, wire.B64(senderKey.Seed()), signed), token, nil
}

// revocations is the owner record last published.
type revocations struct {
	RevSeq      int64              `json:"rev_seq"`
	TimestampUs uint64             `json:"timestamp_us"`
	Revoked     map[string]float64 `json:"revoked"`
}

// revoke checks the pass id and has the mode revoke the pass and publish the owner record that lists it.
func (o *owner) revoke(jti string) error {
	if !wire.IDPattern.MatchString(jti) {
		return fmt.Errorf("%q is not a pass id (32 lowercase hex characters)", jti)
	}
	return o.mode.revoke(jti)
}

// remove takes a device off the list passes are signed for: the issuer's in the issuer mode, and this machine's
// known_devices. The device itself keeps running, and a pass granted before keeps working on it until it expires.
func (o *owner) remove(device string) error {
	if !wire.NamePattern.MatchString(device) {
		return fmt.Errorf("%q is not a name: 1-64 letters, digits, - or _", device)
	}
	pins, err := o.known.pinned()
	if err != nil {
		return err
	}
	_, pinned := pins[device]
	if err := o.mode.removeDevice(device, pinned); err != nil {
		return err
	}
	from := "the issuer's list"
	if o.iss == nil {
		from = o.known.path
	}
	if pinned {
		if err := o.known.unpin(device); err != nil {
			return fmt.Errorf("%s is off %s, but %w", device, from, err)
		}
		if o.iss != nil {
			from += " and " + o.known.path
		}
	}
	o.out.say("removed %s from %s: no new pass names it. A pass granted before still names it and works on it until it expires (device-access revoke <jti> ends one sooner); the device keeps running until sudo device-access uninstall runs on it. Added again, it has a new node key: a bundle made before (device-access pass) names the old one and no longer reaches it, so give new bundles; a member's device-access gets a new pass by itself",
		device, from)
	return nil
}

// devices lists the devices with their board records: in the issuer mode the ones the caller's rule covers as the
// issuer holds them (GET /me; every one for the owner, all_devices), in the local mode the ones enrolled on this machine.
func (o *owner) devices() error {
	if o.iss != nil {
		return o.issuerDevices()
	}
	return o.localDevices()
}

func (o *owner) localDevices() error {
	pins, err := o.known.pinned()
	if err != nil {
		return err
	}
	if len(pins) == 0 {
		o.out.print(fmt.Sprintf("no device enrolled (%s)", o.known.path))
	}
	for _, name := range slices.Sorted(maps.Keys(pins)) {
		o.out.print(fmt.Sprintf("%s  node key %s  %s", name, pins[name], deviceState(o.board, pins[name])))
	}
	return nil
}

func (o *owner) issuerDevices() error {
	me, err := o.iss.me()
	if errors.Is(err, errNoMe) {
		o.out.say("device-access: %v; these are the devices enrolled on this machine", err)
		return o.localDevices()
	}
	if err != nil {
		return err
	}
	shown, whose := me.Registered, "that your rule covers"
	if me.Admin && me.AllDevices != nil {
		shown, whose = me.AllDevices, "(you are the owner: every device)" // the owner sees every device, rule or not
	}
	if len(shown) == 0 {
		o.out.print(fmt.Sprintf("no device in the issuer %s %s", o.iss.base, whose))
	}
	for _, device := range shown {
		name, key := withoutControls(device.Name), withoutControls(device.NodeKey)
		o.out.print(fmt.Sprintf("%s  node key %s  %s", name, key, deviceState(o.board, device.NodeKey)))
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

// readJSON reads an item written by writeJSON. A missing item reads as {}: a map comes back empty, not nil.
func readJSON[T any](store Store, account string) (T, error) {
	var value T
	text, found, err := store.Read(account)
	if err != nil {
		return value, err
	}
	if !found {
		return value, json.Unmarshal([]byte("{}"), &value)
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
