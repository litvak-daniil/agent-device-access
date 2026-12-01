// Package cli is the command line of all three roles (README.md has the flow, CONTRACT.md the wire): the owner issues
// keys, a user (a Claude, a Codex, a person) runs orders with its own pass, and the device runs the node.
//
// Exit codes: 0 done; 1 a device-access error; 2 a usage error; for `exec`, the device's exit code, or 255 when
// device-access itself failed or the device refused or cut the order (the convention of ssh(1)).
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/node"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const execFailed = 255

const usage = `usage: device-access <command> ...

owner (on his Mac):
  init                                  make the owner key (add makes it when there is none)
  add <device> [--arch arm64|amd64 | --download-url URL] [--sha256 HEX] [--kinds info,exec]
      [--relays wss://..,..] [--wait 10m]
                                        print the one line to paste on the device, with the sha256 of
                                        --sha256 or of <URL>.sha256, then the two short lines to type
                                        instead; wait until it joined
  enroll <device>                       pin a device whose add stopped waiting before it joined
  pass <user> --devices a,b [--kinds info,exec] [--days 7]
                                        print the user's bundle, a secret like an API key
  revoke <jti>                          revoke a pass and publish the owner record
  devices                               the enrolled devices and their board records
  approve [<id>]                        issuer mode: list the requests that wait for approval, or approve one
  import                                issuer mode, once, on the Mac that held the owner key: send its passes
                                        and revocations (never the owner key) to the issuer, so that the issuer
                                        publishes above its owner record and can revoke its passes
user (a Claude, a Codex, a person):
  use <bundle>|-                        keep a bundle in this machine's store as the default user; - reads stdin
  status [--sender NAME]                who I am, what my pass allows, which devices are online
  info <device> [--sender NAME]         the device's system facts
  exec <device> [--timeout-s 60] [--sender NAME] -- <command>
                                        run a shell command on the device as root
  login [--provider github|google]      issuer mode: log in through the browser (OAuth PKCE, redirect to
                                        127.0.0.1:53682); with a second factor it asks the authenticator's
                                        code; the session is kept in this machine's store
  login --password [--email E]          issuer mode: log in with the email and password the owner created: the
                                        email from --email or one line of stdin, then the password as one line
                                        of stdin (on a terminal it shows as typed: pipe it in to hide it), then
                                        the code as above
  mfa enroll                            issuer mode: add a TOTP second factor: prints its otpauth URI and secret
                                        for an authenticator app, asks one code; the owner's commands need it
  logout                                delete that session from the store
  request <device>,.. [--kinds info] [--days 1] [--agent NAME]
                                        issuer mode: ask for a pass for this machine's own key (one per
                                        agent name); a pass comes back and becomes the default user, or the
                                        request waits until the owner approves it: then run it again. info
                                        and exec send the same request again once half the pass's life is gone
issuer mode (DEVICE_ACCESS_ISSUER unset is the local mode, the owner key on this machine):
  DEVICE_ACCESS_ISSUER                  the project URL https://<ref>.supabase.co; the issuer holds the owner
                                        key: init refuses, and add, enroll, pass and revoke go through it
  DEVICE_ACCESS_ISSUER_KEY              the project's publishable key, sent as apikey; required with it
  DEVICE_ACCESS_ISSUER_TOKEN            optional: an access token used instead of the session of login (CI)
device (Linux with systemd, as root):
  join <code>|<invite>|- [--gateways URL,..]
                                        install the node as a systemd service; - reads the code or the invite
                                        from stdin; a code's record is read through --gateways
  check                                 the service, the node key, the board record, the relays
  run                                   the node itself, what the service starts
  uninstall [--purge]                   remove it; --purge also the state and the node key
  version
`

// output writes results to stdout and explanations to stderr, so that `$(device-access pass ...)` is the bundle.
type output struct{ stdout, stderr io.Writer }

func (o *output) print(text string) { fmt.Fprintln(o.stdout, text) }

func (o *output) say(format string, args ...any) { fmt.Fprintf(o.stderr, format+"\n", args...) }

// Main runs one command and returns its exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	out := &output{stdout: stdout, stderr: stderr}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	code, err := dispatch(args[0], args[1:], out)
	if errors.Is(err, errUsage) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		out.say("device-access: %v", err)
		if args[0] == "exec" {
			return execFailed
		}
		return 1
	}
	return code
}

var errUsage = errors.New("usage")

func dispatch(command string, args []string, out *output) (int, error) {
	switch command {
	case "run":
		node.Run()
		return 0, nil
	case "join":
		return 0, runJoin(args)
	case "check":
		if len(args) != 0 {
			return 0, errUsage
		}
		return 0, node.Check()
	case "uninstall":
		purge := len(args) == 1 && args[0] == "--purge"
		if len(args) > 1 || (len(args) == 1 && !purge) {
			return 0, errUsage
		}
		return 0, node.Uninstall(purge)
	case "version":
		out.print(node.Version)
		return 0, nil
	}
	store, err := openStore()
	if err != nil {
		return 0, err
	}
	b, err := openBoard()
	if err != nil {
		return 0, err
	}
	known, err := openKnownDevices()
	if err != nil {
		return 0, err
	}
	iss, err := openIssuer(store)
	if err != nil {
		return 0, err
	}
	o := &owner{store: store, known: known, board: b, out: out, issuer: iss}
	switch command {
	case "init":
		return 0, o.init()
	case "add":
		return 0, runAdd(o, args)
	case "enroll":
		device, _, err := positional(args, flag.NewFlagSet("enroll", flag.ContinueOnError))
		if err != nil {
			return 0, err
		}
		return 0, o.enroll(device)
	case "pass":
		return 0, runPass(o, args)
	case "revoke":
		jti, _, err := positional(args, flag.NewFlagSet("revoke", flag.ContinueOnError))
		if err != nil {
			return 0, err
		}
		return 0, o.revoke(jti)
	case "devices":
		return 0, o.devices()
	case "use":
		if len(args) != 1 {
			return 0, errUsage
		}
		return 0, use(store, args[0], out)
	case "status":
		flags := flag.NewFlagSet("status", flag.ContinueOnError)
		sender := flags.String("sender", os.Getenv("DEVICE_ACCESS_SENDER"), "")
		if err := flags.Parse(args); err != nil {
			return 0, errUsage
		}
		return 0, status(store, b, *sender, out)
	case "info":
		return runInfo(store, b, iss, args, out)
	case "exec":
		return runExec(store, b, iss, args, out)
	case "login":
		return 0, runLogin(iss, args, out)
	case "mfa":
		if len(args) != 1 || args[0] != "enroll" {
			return 0, errUsage
		}
		if iss == nil {
			return 0, needIssuer("mfa enroll")
		}
		return 0, mfaEnroll(iss, newPrompt(out))
	case "import":
		if len(args) != 0 {
			return 0, errUsage
		}
		if iss == nil {
			return 0, needIssuer("import")
		}
		return 0, o.importLedger()
	case "logout":
		if len(args) != 0 {
			return 0, errUsage
		}
		return 0, logout(store, out)
	case "request":
		return 0, runRequest(iss, store, args, out)
	case "approve":
		if len(args) > 1 || (len(args) == 1 && strings.HasPrefix(args[0], "-")) {
			return 0, errUsage
		}
		if iss == nil {
			return 0, needIssuer("approve")
		}
		id := ""
		if len(args) == 1 {
			id = args[0]
		}
		return 0, approve(iss, id, out)
	}
	return 0, errUsage
}

// runLogin reads `login [--provider github|google]` (the browser) or `login --password [--email E]`.
func runLogin(iss *issuer, args []string, out *output) error {
	flags := flag.NewFlagSet("login", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	provider := flags.String("provider", "github", "")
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
	if iss == nil {
		return needIssuer("login")
	}
	if *password {
		return loginPassword(iss, *email, newPrompt(out))
	}
	return login(iss, *provider, newPrompt(out))
}

func runRequest(iss *issuer, store Store, args []string, out *output) error {
	flags := flag.NewFlagSet("request", flag.ContinueOnError)
	kinds := flags.String("kinds", "info", "")
	days := flags.Int("days", 1, "")
	agent := flags.String("agent", "", "")
	devices, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 {
		return errUsage
	}
	if iss == nil {
		return needIssuer("request")
	}
	return request(iss, store, wire.CommaList(devices), wire.CommaList(*kinds), *days, *agent, out)
}

// positional reads `<value> [flags]`: the first argument, then the flags after it.
func positional(args []string, flags *flag.FlagSet) (string, []string, error) {
	flags.SetOutput(io.Discard)
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", nil, errUsage
	}
	if err := flags.Parse(args[1:]); err != nil {
		return "", nil, errUsage
	}
	return args[0], flags.Args(), nil
}

// runJoin reads `join <invite>|<code>|- [--gateways URL,..]`; "-" (the invite or the code on stdin) is not a flag.
func runJoin(args []string) error {
	if len(args) == 0 || (args[0] != "-" && strings.HasPrefix(args[0], "-")) {
		return errUsage
	}
	flags := flag.NewFlagSet("join", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	gatewayList := flags.String("gateways", strings.Join(wire.PublicGateways, ","), "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	codeGateways := wire.CommaList(*gatewayList)
	if err := wire.CheckURLs("--gateways", codeGateways, "http://", "https://"); err != nil {
		return err
	}
	return node.Join(args[0], codeGateways)
}

func runAdd(o *owner, args []string) error {
	flags := flag.NewFlagSet("add", flag.ContinueOnError)
	arch := flags.String("arch", "arm64", "")
	url := flags.String("download-url", "", "")
	sum := flags.String("sha256", "", "")
	kinds := flags.String("kinds", "info,exec", "")
	relayList := flags.String("relays", strings.Join(relays(), ","), "")
	wait := flags.Duration("wait", 10*time.Minute, "")
	device, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 {
		return errUsage
	}
	archGiven := false
	flags.Visit(func(f *flag.Flag) { archGiven = archGiven || f.Name == "arch" })
	if archGiven && *url != "" {
		return errors.New("give --arch or --download-url, not both")
	}
	if *url == "" {
		if *arch != "arm64" && *arch != "amd64" {
			return fmt.Errorf("--arch %q is not arm64 or amd64", *arch)
		}
		*url = releaseDownload(*arch)
	}
	return o.add(addOptions{device: device, downloadURL: *url, sha256: *sum, kinds: wire.CommaList(*kinds), relays: wire.CommaList(*relayList), wait: *wait})
}

func runPass(o *owner, args []string) error {
	flags := flag.NewFlagSet("pass", flag.ContinueOnError)
	devices := flags.String("devices", "", "")
	kinds := flags.String("kinds", "info,exec", "")
	days := flags.Int("days", 7, "")
	user, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 || *devices == "" {
		return errUsage
	}
	bundle, token, err := o.pass(user, wire.CommaList(*devices), wire.CommaList(*kinds), *days)
	if err != nil {
		return err
	}
	o.out.print(bundle)
	o.out.say(`the line above is the bundle of %[1]s: a secret like an API key. Whoever holds it can run %[2]s on %[3]s until %[4]s.
Give it to the user or agent as a secret, then either
  export %[5]s=<bundle>          (an agent's environment or a cloud secret)
  device-access use <bundle>     (keeps it in that machine's store)
Revoke it with: device-access revoke %[6]s`,
		user, strings.Join(token.Kinds, ","), *devices, passExpiry(token.Exp), bundleEnv, token.Jti)
	return nil
}

func runInfo(store Store, b *board, iss *issuer, args []string, out *output) (int, error) {
	flags := flag.NewFlagSet("info", flag.ContinueOnError)
	sender := flags.String("sender", os.Getenv("DEVICE_ACCESS_SENDER"), "")
	device, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 {
		return 0, errUsage
	}
	answer, err := ask(store, b, iss, *sender, device, "info", map[string]any{}, infoPatience, out)
	if err != nil {
		return 0, err
	}
	if answer.Decision != "accepted" {
		return 0, fmt.Errorf("%s %s the order: %s", device, answer.Decision, answer.Reason)
	}
	out.print(answer.Output)
	return 0, nil
}

func runExec(store Store, b *board, iss *issuer, args []string, out *output) (int, error) {
	flags := flag.NewFlagSet("exec", flag.ContinueOnError)
	sender := flags.String("sender", os.Getenv("DEVICE_ACCESS_SENDER"), "")
	timeout := flags.Int("timeout-s", 60, "")
	device, words, err := positional(args, flags)
	if err != nil || len(words) == 0 {
		return 0, errUsage
	}
	command := strings.Join(words, " ") // as ssh does
	patience := time.Duration(*timeout)*time.Second + execPatienceExtra
	answer, err := ask(store, b, iss, *sender, device, "exec", map[string]any{"cmd": command, "timeout_s": *timeout}, patience, out)
	if err != nil {
		return 0, err
	}
	fmt.Fprint(out.stdout, answer.Output)
	if answer.Decision != "accepted" || answer.ExitCode == nil {
		out.say("device-access: %s %s the order: %s", device, answer.Decision, answer.Reason)
		return execFailed, nil
	}
	return *answer.ExitCode, nil
}
