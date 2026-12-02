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
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	// An invite expires when add stops waiting, plus inviteClockMargin: the device checks the expiry against its
	// gateways' time, which may run some minutes ahead of the owner's clock, and must not refuse a line that add
	// would still pin. maxWait caps add --wait, and so the invite, at a day.
	maxWait           = 24 * time.Hour
	inviteClockMargin = 5 * time.Minute
	day               = 24 * time.Hour
	// A node refuses a pass this long past its exp anyway, even with a clock a day behind.
	revokedKeptAfterExpiry = day
	pollEvery              = 5 * time.Second
	// The issuer's MAX_DAYS (supabase/functions/issuer/lib.ts); a longer local pass would block import (31 days max).
	maxPassDays       = 30
	revokeTakesEffect = "devices refuse it within 5 min; one offline for over 2 hours may miss it: run revoke again when it is back"
)

func checkDays(days int) error {
	if days < 1 || days > maxPassDays {
		return fmt.Errorf("--days %d is not a whole number from 1 to %d", days, maxPassDays)
	}
	return nil
}

// downloadURL admits nothing a shell would read differently inside single quotes.
var (
	downloadURL = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%+/-]*)?$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type owner struct {
	store Store
	known knownDevices
	board *board
	out   *output
	mode  ownerMode
	iss   *issuer // nil in the local mode
}

type ownerMode interface {
	ensureKey() error
	publicKey() (ed25519.PublicKey, error)
	signInvite(invite wire.Invite) (string, error)
	registerDevice(device, nodeKey string) error
	signPass(user string, sender ed25519.PrivateKey, devices, kinds []string, days int) (string, wire.Token, error)
	revoke(jti string) error
	// pinned: this machine's known_devices has the device.
	removeDevice(device string, pinned bool) error
}

func openOwner(e *env) *owner {
	o := &owner{store: e.store, known: e.known, board: e.board, out: e.out, iss: e.iss}
	if e.iss == nil {
		o.mode = &localMode{store: e.store, known: e.known, board: e.board, out: e.out}
	} else {
		o.mode = &issuerMode{issuer: e.iss, out: e.out}
	}
	return o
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
	wait := flags.Duration("wait", 10*time.Minute, "")
	device, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 || *wait <= 0 {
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
		kinds: wire.CommaList(*kinds), wait: *wait})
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
	e.out.say("the line above is the bundle of %s, a secret like an API key: it runs %s on %s until %s",
		user, strings.Join(token.Kinds, ","), *devices, passExpiry(token.Exp))
	e.out.say("revoke it with: device-access revoke %s", token.Jti)
	return nil
}

type addOptions struct {
	device      string
	os          deviceOS
	arch        string
	downloadURL string
	sha256      string
	kinds       []string
	wait        time.Duration
}

func (opts addOptions) downloads() []download {
	if opts.downloadURL != "" {
		return []download{{url: opts.downloadURL, sha256: opts.sha256}}
	}
	if opts.arch != "" {
		return []download{{url: releaseDownload(opts.os, opts.arch), sha256: opts.sha256}}
	}
	downloads := make([]download, 0, len(opts.os.archs))
	for _, arch := range opts.os.archs {
		downloads = append(downloads, download{url: releaseDownload(opts.os, arch.name), machines: arch.machines})
	}
	return downloads
}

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

// add makes a new invite every time, which expires when add stops waiting: the invite of an earlier add is forgotten;
// a device that ran its line runs the new one, and keeps its node key.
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
	if opts.wait > maxWait {
		return fmt.Errorf("--wait %s is longer than an invite may live, %s", durationText(opts.wait), durationText(maxWait))
	}
	if err := wire.CheckURLs("DEVICE_ACCESS_RELAYS", relays(), "ws://", "wss://"); err != nil {
		return err
	}
	downloads := opts.downloads()
	if err := readChecksums(downloads); err != nil {
		return fmt.Errorf("add prints no line without the download's sha256: %s; give --sha256 <hex of the file> with --arch or --download-url",
			withoutControls(err.Error()))
	}
	if err := o.mode.ensureKey(); err != nil {
		return err
	}
	ownerPub, err := o.mode.publicKey()
	if err != nil {
		return err
	}
	start, life := time.Now(), min(opts.wait+inviteClockMargin, maxWait)
	exp, deadline := start.Add(life), start.Add(min(opts.wait, life))
	blob, inviteKey, err := o.invite(opts, ownerPub, exp)
	if err != nil {
		return err
	}
	if o.iss != nil {
		// The kept sign-in link makes every owner command go to its group's issuer: say which one this device will trust.
		o.out.say("this device will trust the owner key of %s: a pass works on it only when that issuer signed it", o.iss.identityText())
	}
	o.out.say("on %s, %s:", opts.device, pasteWhere(opts.os.name))
	o.out.print(oneLine(opts.os.name, downloads, blob))
	o.out.say("waiting up to %s for %s to join; its join must print the owner key %s", durationText(opts.wait), opts.device, wire.B64(ownerPub))
	record, err := o.waitForEnrollment(opts.device, inviteKey, deadline)
	if err != nil {
		return err
	}
	if err := o.pinAndRegister(opts.device, record); err != nil {
		return err
	}
	device, err := o.waitForDeviceRecord(record.DeviceKey, deadline)
	if err != nil {
		return fmt.Errorf("%s joined and is pinned (node key %s), but %w", opts.device, record.DeviceKey, err)
	}
	next := "device-access pass <user> --devices " + opts.device
	if o.iss != nil {
		next = "device-access exec " + opts.device + " -- uname -a"
	}
	o.out.say("%s is ready: node key %s, node %s; next: %s", opts.device, record.DeviceKey, device.NodeVersion, next)
	return nil
}

// The invite's key lives only in this add: nothing is stored, so nothing can pin a device under it later.
func (o *owner) invite(opts addOptions, ownerPub ed25519.PublicKey, exp time.Time) (string, ed25519.PublicKey, error) {
	invitePub, invitePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	invite := wire.Invite{
		V: wire.Version, Typ: "invite", Name: opts.device, OwnerKey: wire.B64(ownerPub),
		InviteSeed: wire.B64(invitePriv.Seed()), Gateways: o.board.client.Gateways, Relays: relays(), Kinds: opts.kinds,
		Exp: float64(exp.Unix()),
	}
	blob, err := o.mode.signInvite(invite)
	return blob, invitePub, err
}

var errNotJoined = errors.New("not joined yet")

// Records naming different devices fail: anyone who saw the install line holds the invite key and could publish one.
func (o *owner) enrollment(device string, invitePub ed25519.PublicKey) (records.Enrollment, error) {
	packets, results := o.board.verified(invitePub)
	if len(packets) == 0 {
		return records.Enrollment{}, fmt.Errorf("%w: no gateway serves an enrollment record for %s (%s)", errNotJoined, device, pkarr.ResultsText(results))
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

// A record read after the deadline is not taken: the deadline is never past the invite's expiry.
func (o *owner) waitForEnrollment(device string, invitePub ed25519.PublicKey, deadline time.Time) (records.Enrollment, error) {
	for {
		record, err := o.enrollment(device, invitePub)
		if err != nil && !errors.Is(err, errNotJoined) {
			return records.Enrollment{}, err
		}
		if time.Now().After(deadline) {
			why := "its enrollment record came after the wait"
			if err != nil {
				why = err.Error()
			}
			return records.Enrollment{}, fmt.Errorf("%s did not join in time (%s): run device-access add %s again and its new line on the device; a device that ran this line meanwhile joins again and keeps its node key",
				device, why, device)
		}
		if err == nil {
			return record, nil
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

func (o *owner) pinAndRegister(device string, record records.Enrollment) error {
	if err := o.known.pin(device, record.DeviceKey); err != nil {
		return err
	}
	return o.mode.registerDevice(device, record.DeviceKey)
}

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

type revocations struct {
	RevSeq      int64              `json:"rev_seq"`
	TimestampUs uint64             `json:"timestamp_us"`
	Revoked     map[string]float64 `json:"revoked"`
}

func (o *owner) revoke(jti string) error {
	if !wire.IDPattern.MatchString(jti) {
		return fmt.Errorf("%q is not a pass id (32 lowercase hex characters)", jti)
	}
	return o.mode.revoke(jti)
}

// The device keeps running, and a pass granted before keeps working on it until it expires.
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
	o.out.say("removed %s from %s: no new pass names it; a pass granted before works on it until it expires", device, from)
	o.out.say("it keeps running until sudo device-access uninstall runs on it")
	return nil
}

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
		shown, whose = me.AllDevices, "(you are the owner: every device)"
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

// A missing item reads as {}: a map comes back empty, not nil.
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
