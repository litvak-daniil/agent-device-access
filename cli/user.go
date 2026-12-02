package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/channel"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// bundleEnv holds a user's bundle, a secret like an API key.
const bundleEnv = "DEVICE_ACCESS_BUNDLE"

var blobShape = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

const (
	infoPatience      = 30 * time.Second
	execPatienceExtra = 30 * time.Second // for delivery and a device restart on the way
	// onlineWithin: a node publishes its record at start and every hour, so a newer one means it ran within the hour.
	onlineWithin = 70 * time.Minute
)

func runUse(e *env, args []string) error {
	if len(args) != 1 {
		return errUsage
	}
	return use(e.store, args[0], e.out)
}

func runStatus(e *env, args []string) error {
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	sender := flags.String("sender", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	return status(e.store, e.board, e.iss, *sender, e.out)
}

func runInfo(e *env, args []string) error {
	flags := flag.NewFlagSet("info", flag.ContinueOnError)
	sender := flags.String("sender", "", "")
	device, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 {
		return errUsage
	}
	answer, err := ask(e.store, e.board, e.iss, *sender, device, "info", map[string]any{}, infoPatience, e.out)
	if err != nil {
		return err
	}
	if answer.Decision != "accepted" {
		return fmt.Errorf("%s %s the order: %s", device, answer.Decision, answer.Reason)
	}
	e.out.print(answer.Output)
	return nil
}

func runExec(e *env, args []string) error {
	flags := flag.NewFlagSet("exec", flag.ContinueOnError)
	sender := flags.String("sender", "", "")
	timeout := flags.Int("timeout-s", 60, "")
	device, words, err := positional(args, flags)
	if err != nil || len(words) == 0 {
		return errUsage
	}
	command := strings.Join(words, " ") // as ssh does
	patience := time.Duration(*timeout)*time.Second + execPatienceExtra
	answer, err := ask(e.store, e.board, e.iss, *sender, device, "exec", map[string]any{"cmd": command, "timeout_s": *timeout}, patience, e.out)
	if err != nil {
		return err
	}
	fmt.Fprint(e.out.stdout, answer.Output)
	if answer.Decision != "accepted" || answer.ExitCode == nil {
		e.out.say("device-access: %s %s the order: %s", device, answer.Decision, answer.Reason)
		return exitCode(execFailed)
	}
	return exitCode(*answer.ExitCode)
}

func runMFA(e *env, args []string) error {
	if len(args) != 1 || args[0] != "enroll" {
		return errUsage
	}
	if e.iss == nil {
		return needIssuer("mfa enroll")
	}
	return mfaEnroll(e.iss, newPrompt(e.out))
}

func runLogout(e *env, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	return logout(e.store, e.iss, e.out)
}

func runLogin(e *env, args []string) error {
	iss := e.iss
	link := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		link, args = args[0], args[1:]
	}
	flags := flag.NewFlagSet("login", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	provider := flags.String("provider", "google", "")
	password := flags.Bool("password", false, "")
	email := flags.String("email", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if (*password && given["provider"]) || (!*password && given["email"]) {
		return errors.New("give --provider for the browser's login, or --password with --email, not both")
	}
	if link != "" {
		var err error
		if iss, err = issuerFromLink(link, iss, e.store); err != nil {
			return err
		}
	}
	if iss == nil {
		return needIssuer("login")
	}
	if *password {
		return loginPassword(iss, *email, newPrompt(e.out))
	}
	return login(iss, *provider, newPrompt(e.out))
}

func runRequest(e *env, args []string) error {
	flags := flag.NewFlagSet("request", flag.ContinueOnError)
	kinds := flags.String("kinds", "info", "")
	days := flags.Int("days", 1, "")
	agent := flags.String("agent", "", "")
	devices, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 {
		return errUsage
	}
	if e.iss == nil {
		return needIssuer("request")
	}
	return request(e.iss, e.store, wire.CommaList(devices), wire.CommaList(*kinds), *days, *agent, e.out)
}

type bundle struct {
	V      int    `json:"v"`
	Typ    string `json:"typ"`
	Sender string `json:"sender"`
	Seed   string `json:"seed"`
	Pass   string `json:"pass"`
}

func bundleText(sender, seed, pass string) string {
	raw, _ := json.Marshal(bundle{V: wire.Version, Typ: "bundle", Sender: sender, Seed: seed, Pass: pass}) // strings always marshal
	return wire.B64(raw)
}

type identity struct {
	name      string
	key       ed25519.PrivateKey
	pass      string
	token     wire.Token
	transport keys.Transport
	source    string
}

func identityFromBundle(text, source string) (identity, error) {
	var b bundle
	raw, err := wire.Unb64(strings.TrimSpace(text))
	if err == nil {
		err = json.Unmarshal(raw, &b)
	}
	if err != nil || b.Typ != "bundle" || b.V != wire.Version {
		return identity{}, fmt.Errorf("%s does not hold a bundle of device-access pass; copy it again in full", source)
	}
	return identityFrom(b.Sender, b.Seed, b.Pass, source)
}

// identityFrom checks the pass without the owner key, but it must be the pass of this name and seed.
func identityFrom(name, seed, pass, source string) (identity, error) {
	key, err := wire.Seed(seed)
	var token wire.Token
	if err == nil {
		err = wire.Peek(pass, &token)
	}
	if err != nil || !blobShape.MatchString(pass) || token.V != wire.Version || token.Typ != "token" {
		return identity{}, fmt.Errorf("%s do not hold a seed and a pass of contract v3", source)
	}
	if !wire.NamePattern.MatchString(name) {
		return identity{}, fmt.Errorf("%s name the user %q, which is not 1-64 letters, digits, - or _", source, name)
	}
	if token.Sub != name || token.SenderKey != wire.B64(key.Public().(ed25519.PublicKey)) {
		return identity{}, fmt.Errorf("%s hold the pass of %q or another seed, not of %s", source, token.Sub, name)
	}
	transport, err := keys.Derive(key.Seed())
	if err != nil {
		return identity{}, err
	}
	return identity{name: name, key: key, pass: pass, token: token, transport: transport, source: source}, nil
}

var errNoUser = errors.New("no user")

// DEVICE_ACCESS_BUNDLE wins; else sender:<name>, the name from --sender or the last use.
func loadIdentity(store Store, name string) (identity, error) {
	if text := os.Getenv(bundleEnv); text != "" {
		id, err := identityFromBundle(text, bundleEnv)
		if err == nil && name != "" && name != id.name {
			err = fmt.Errorf("%s holds the pass of %s, not of %s", bundleEnv, id.name, name)
		}
		return id, err
	}
	if name == "" {
		stored, found, err := store.Read(defaultSenderAccount)
		if err != nil {
			return identity{}, err
		}
		if !found {
			return identity{}, fmt.Errorf("%w: set %s to the bundle the owner gave you, or run device-access use <bundle>; as a member, run device-access login <sign-in link>", errNoUser, bundleEnv)
		}
		name = stored
	}
	stored, found, err := store.Read(senderAccount(name))
	if err != nil {
		return identity{}, err
	}
	if !found {
		return identity{}, fmt.Errorf("no pass for %s in %s: run device-access use <bundle>", name, store.Where())
	}
	seed, pass, _ := strings.Cut(stored, ":")
	return identityFrom(name, seed, pass, store.Where()+" item "+senderAccount(name))
}

// "-" reads stdin, so the bundle stands in no process's arguments or shell history; it writes under the renewal lock.
func use(store Store, text string, out *output) error {
	if text == "-" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxStdinBytes))
		if err != nil {
			return fmt.Errorf("read the bundle from stdin: %w", err)
		}
		text = string(raw)
	}
	id, err := identityFromBundle(text, "the bundle")
	if err != nil {
		return err
	}
	unlock, err := lockRenewal(runOutLockPatience)
	if err != nil {
		return err
	}
	defer unlock()
	return keep(store, id, out)
}

func keep(store Store, id identity, out *output) error {
	if err := storePass(store, id); err != nil {
		return err
	}
	if err := store.Write(defaultSenderAccount, id.name); err != nil {
		return err
	}
	out.say("stored the pass of %s in %s; it is the default user now: device-access status", id.name, store.Where())
	return nil
}

func storePass(store Store, id identity) error {
	return store.Write(senderAccount(id.name), wire.B64(id.key.Seed())+":"+id.pass)
}

func status(store Store, b *board, iss *issuer, name string, out *output) error {
	if iss != nil {
		out.print(fmt.Sprintf("issuer %s (from %s)", iss.base, iss.source))
		out.print(memberLine(iss))
	}
	id, err := loadIdentity(store, name)
	if errors.Is(err, errNoUser) && iss != nil {
		out.print("no pass yet: the first info or exec gets one by your rule")
		return nil
	}
	if err != nil {
		return err
	}
	exp := time.Unix(int64(id.token.Exp), 0)
	left := "expired"
	if remaining := time.Until(exp); remaining > 0 {
		left = durationText(remaining.Round(time.Minute)) + " left"
	}
	out.print(fmt.Sprintf("user %s (from %s); pass %s expires %s (%s); kinds %s",
		id.name, id.source, id.token.Jti, passExpiry(id.token.Exp), left, strings.Join(id.token.Kinds, ",")))
	renewalLine, err := renewalStatus(store, id)
	if err != nil {
		return err
	}
	if renewalLine != "" {
		out.print(renewalLine)
	}
	for _, host := range id.token.Hosts {
		out.print(fmt.Sprintf("%s  %s", host.Name, deviceState(b, host.Key)))
	}
	return nil
}

func passExpiry(exp float64) string {
	return time.Unix(int64(exp), 0).UTC().Format("2006-01-02 15:04 UTC")
}

// durationText reads like "1 day", "23 hours 41 min", "10 min" or "30 s", not like Go's "23h41m0s".
func durationText(d time.Duration) string {
	if d < 0 {
		return "-" + durationText(-d)
	}
	if d > 0 && d < time.Second {
		return fmt.Sprintf("%d ms", d.Milliseconds())
	}
	d = d.Round(time.Second)
	if d >= day && d%day == 0 {
		return countText(int(d/day), "day")
	}
	var parts []string
	if hours := int(d / time.Hour); hours > 0 {
		parts = append(parts, countText(hours, "hour"))
	}
	if minutes := int(d % time.Hour / time.Minute); minutes > 0 {
		parts = append(parts, fmt.Sprintf("%d min", minutes))
	}
	if seconds := int(d % time.Minute / time.Second); seconds > 0 || len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("%d s", seconds))
	}
	return strings.Join(parts, " ")
}

// countText is "1 day" or "7 days".
func countText(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

func deviceState(b *board, nodeKey string) string {
	key, err := wire.PublicKey(nodeKey)
	if err != nil {
		return "offline: the node key is not b64 of 32 bytes"
	}
	packet, results, err := b.newest(key)
	if err != nil {
		return "unknown: " + err.Error()
	}
	if packet == nil {
		return "offline: no device record on the board (" + pkarr.ResultsText(results) + ")"
	}
	record, err := records.ParseDevice(key, *packet)
	if err != nil {
		return "unknown: " + err.Error()
	}
	age := time.Since(time.UnixMicro(int64(record.Timestamp))).Round(time.Minute)
	state := "online"
	if age > onlineWithin {
		state = "offline"
	}
	return fmt.Sprintf("%s (record published %s ago, node %s)", state, durationText(age), record.NodeVersion)
}

// An old record is said on stderr, and the order still goes: the record may be late while the device is up.
func ask(store Store, b *board, iss *issuer, name, device, kind string, args map[string]any, patience time.Duration, out *output) (wire.Answer, error) {
	id, me, err := userFor(store, iss, name, device, out)
	if err != nil {
		return wire.Answer{}, err
	}
	var nodeKey string
	for _, host := range id.token.Hosts {
		if host.Name == device {
			nodeKey = host.Key
		}
	}
	if nodeKey == "" {
		return wire.Answer{}, fmt.Errorf("the pass of %s does not name %s", id.name, device)
	}
	if err := kindErr(store, id, device, kind, me); err != nil {
		return wire.Answer{}, err
	}
	key, err := wire.PublicKey(nodeKey)
	if err != nil {
		return wire.Answer{}, err
	}
	packet, results, err := b.newest(key)
	if err != nil {
		return wire.Answer{}, err
	}
	if packet == nil {
		return wire.Answer{}, fmt.Errorf("no gateway serves a device record for %s (%s): it has not been online since its install, or its record expired (it is published at start and hourly)", device, pkarr.ResultsText(results))
	}
	record, err := records.ParseDevice(key, *packet)
	if err != nil {
		return wire.Answer{}, fmt.Errorf("the device record of %s: %w", device, err)
	}
	if age := time.Since(time.UnixMicro(int64(record.Timestamp))).Round(time.Minute); age > onlineWithin {
		out.say("device-access: %s looks offline: its record was published %s ago (a running node publishes it hourly); sending the order anyway, waiting up to %s",
			device, durationText(age), durationText(patience))
	}
	message, orderID, err := orderMessage(id, device, kind, args)
	if err != nil {
		return wire.Answer{}, err
	}
	link, err := channel.Open(id.transport, record)
	if err != nil {
		return wire.Answer{}, err
	}
	defer link.Close()
	blob, err := link.Deliver(message, patience)
	if err != nil {
		return wire.Answer{}, err
	}
	return checkedAnswer(blob, key, device, orderID)
}

// kindErr refuses here, before anything goes out, an order whose kind the pass does not name: the device would refuse
// it with "kind not in token". It names request only where request works: a pass from the issuer (one with its renewal
// item; DEVICE_ACCESS_BUNDLE has none), for an issuer whose GET /me in this command (me, nil when not asked) says the
// rule covers the device and allows the kind; else the owner gives the kind.
func kindErr(store Store, id identity, device, kind string, me *meAnswer) error {
	if slices.Contains(id.token.Kinds, kind) {
		return nil
	}
	refused := fmt.Sprintf("your pass for %s allows %s only", device, strings.Join(id.token.Kinds, ","))
	if me == nil || coverErr(*me, device) != nil || !slices.Contains(me.Rule.Kinds, kind) {
		return fmt.Errorf("%s; ask the owner for a pass with %s", refused, kind)
	}
	r, err := renewalOf(store, id)
	if err != nil || r == nil {
		return fmt.Errorf("%s; ask the owner for a pass with %s", refused, kind)
	}
	var kinds []string
	for _, each := range id.token.Kinds {
		if slices.Contains(me.Rule.Kinds, each) {
			kinds = append(kinds, each)
		}
	}
	command := "device-access request " + device + " --kinds " + strings.Join(append(kinds, kind), ",")
	if r.Agent != "" {
		command += " --agent " + r.Agent
	}
	return fmt.Errorf("%s; your rule allows %s: %s", refused, kind, command)
}

func orderMessage(id identity, device, kind string, args map[string]any) (wire.OrderMessage, string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return wire.OrderMessage{}, "", err
	}
	argsJSON := map[string]json.RawMessage{}
	for name, value := range args {
		encoded, err := json.Marshal(value)
		if err != nil {
			return wire.OrderMessage{}, "", err
		}
		argsJSON[name] = encoded
	}
	order := wire.Order{
		V: wire.Version, Typ: "order", OrderID: hex.EncodeToString(raw), Host: device, Kind: kind, Args: argsJSON,
		IssuedAt: float64(time.Now().UnixNano()) / 1e9, ReplyX25519: wire.B64(id.transport.X25519.PublicKey().Bytes()),
	}
	signed, err := wire.Sign(id.key, order)
	return wire.OrderMessage{Token: id.pass, Order: signed}, order.OrderID, err
}

// checkedAnswer takes an answer only when the pass's node key signed it for this order and host. sender null is no
// refusal to rely on: the node keeps no answer to an order whose token it could not check.
func checkedAnswer(blob string, nodeKey ed25519.PublicKey, device, orderID string) (wire.Answer, error) {
	var answer wire.Answer
	if wire.Open(nodeKey, blob, &answer) != nil || answer.V != wire.Version || answer.Typ != "answer" {
		return answer, fmt.Errorf("the answer to %s is not signed by %s's node key", orderID, device)
	}
	if answer.OrderID != orderID || answer.Host != device {
		return answer, fmt.Errorf("the answer to %s is signed by %s but answers order %q of host %q", orderID, device, answer.OrderID, answer.Host)
	}
	if answer.Sender == nil {
		return answer, fmt.Errorf("%s could not check the pass of order %s (%s): it trusts another owner key, or the order was altered on the way", device, orderID, answer.Reason)
	}
	return answer, nil
}
