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
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/channel"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// bundleEnv holds a user's bundle: b64 of JSON {"v":3,"typ":"bundle","sender","seed","pass"}. A secret like an API key.
const bundleEnv = "DEVICE_ACCESS_BUNDLE"

// blobShape is a signed blob: base64url parts joined by one ".", nothing else.
var blobShape = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

const (
	infoPatience      = 30 * time.Second
	execPatienceExtra = 30 * time.Second // beyond the command's own timeout: delivery and a device restart on the way
	// onlineWithin: a node publishes its record at start and every hour, so a newer one means it ran within the hour.
	onlineWithin = 70 * time.Minute
)

// The users' commands (a Claude, a Codex, a person).

func runUse(e *env, args []string) error {
	if len(args) != 1 {
		return errUsage
	}
	return use(e.store, args[0], e.out)
}

func runStatus(e *env, args []string) error {
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	sender := flags.String("sender", os.Getenv("DEVICE_ACCESS_SENDER"), "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	return status(e.store, e.board, e.iss, *sender, e.out)
}

func runInfo(e *env, args []string) error {
	flags := flag.NewFlagSet("info", flag.ContinueOnError)
	sender := flags.String("sender", os.Getenv("DEVICE_ACCESS_SENDER"), "")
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

// runExec ends with the device's exit code, or execFailed when the device refused or cut the order.
func runExec(e *env, args []string) error {
	flags := flag.NewFlagSet("exec", flag.ContinueOnError)
	sender := flags.String("sender", os.Getenv("DEVICE_ACCESS_SENDER"), "")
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

// runLogin reads `login [<sign-in link>] [--provider google|github]` (the browser) or `login [<sign-in link>] --password
// [--email E]`. A sign-in link is kept for the later commands (issuerFromLink).
func runLogin(e *env, args []string) error {
	iss := e.iss // a sign-in link given here names the issuer instead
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
		if iss, err = issuerFromLink(link, iss, e.store, e.out); err != nil {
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

// runRequest reads `request <device>,..|'*' [--kinds info] [--days 1] [--agent NAME]`: a pass by the user's rule now.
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

// identity is a user's key and pass, and where they came from.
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

// identityFrom reads the user's own pass without the owner key, but it must be the pass of this name and seed.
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

// errNoUser: no bundle, no --sender and no default user: nothing was kept on this machine yet.
var errNoUser = errors.New("no user")

// loadIdentity: DEVICE_ACCESS_BUNDLE when it is set; else the store's item sender:<name>, where the name is --sender
// (or DEVICE_ACCESS_SENDER) or the user `use` stored last.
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

// use keeps a bundle in the store and makes it the default user; "-" reads it from stdin, so that it stands in no
// process's arguments (readable by every local user) and in no shell history. It writes under the renewal lock, as
// every command that stores a pass does: a renewal that checked the stored pass and then writes its own never writes
// over a bundle kept meanwhile (cli/renewal.go).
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

// keep stores the user's key and pass and makes the user the default one.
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

// storePass writes the user's item sender:<name>, `<seed>:<pass>`.
func storePass(store Store, id identity) error {
	return store.Write(senderAccount(id.name), wire.B64(id.key.Seed())+":"+id.pass)
}

// status says which issuer is in use and from where, the membership there, who I am, what my pass allows, and whether
// each device in it is online.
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
		left = remaining.Round(time.Minute).String() + " left"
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

// passExpiry is a pass's exp (unix seconds, wire.Token.Exp) as the commands print it, in UTC to the minute.
func passExpiry(exp float64) string {
	return time.Unix(int64(exp), 0).UTC().Format("2006-01-02 15:04 UTC")
}

// deviceState is "online" when the device's newest record is younger than onlineWithin, with its age and version.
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
	return fmt.Sprintf("%s (record published %v ago, node %s)", state, age, record.NodeVersion)
}

// ask sends one order to one device: the pass (userFor: renewed when due, or a new one by the rule), the device's key
// from it, its record from the board, then the channel. A record older than onlineWithin is said on stderr before the
// wait, and the order still goes: the record may be late while the device is up.
func ask(store Store, b *board, iss *issuer, name, device, kind string, args map[string]any, patience time.Duration, out *output) (wire.Answer, error) {
	id, err := userFor(store, iss, name, device, out)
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
		out.say("device-access: %s looks offline: its record was published %v ago (a running node publishes it hourly); sending the order anyway, waiting up to %v", device, age, patience)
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

// checkedAnswer takes an answer only when the node key from the pass signed it for this order and host. An answer
// with sender null is not a refusal to rely on: the node keeps no answer to an order whose token it could not check.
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
