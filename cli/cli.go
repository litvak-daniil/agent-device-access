// Package cli is the command line of all three roles (ARCHITECTURE.md has the paths, CONTRACT.md the wire): the owner issues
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
	"strings"
)

const execFailed = 255

const usage = `usage: device-access <command> ...

A member starts with: login <sign-in link>, then exec <device> -- <command>.
The owner starts with: add <device>, then member add <email> (a group) or pass <user> --devices <device>.
More: https://github.com/litvak-daniil/agent-device-access

owner (on the owner's computer: macOS, Linux or Windows):
  init                                  make the owner key (add makes it when there is none)
  add <device> [--os linux|macos|windows] [--arch A | --download-url URL [--sha256 HEX]]
      [--kinds info,exec] [--relays wss://..,..] [--wait 10m]
                                        print the one line to paste on the device (sh on Linux and macOS,
                                        PowerShell on Windows): it picks the release's binary for the
                                        device's arch and checks its sha256, read from <file>.sha256; with
                                        --arch or --download-url one binary, and --sha256 its sha256; then
                                        the two short lines to type instead; wait until it joined
  enroll <device>                       pin a device whose add stopped waiting before it joined
  remove <device>                       take a device off the list passes are signed for (the issuer's, and
                                        this machine's); it keeps running until uninstall runs on it, and a
                                        pass granted before keeps working on it until it expires
  pass <user> --devices a,b [--kinds info,exec] [--days 7]
                                        print the user's bundle, a secret like an API key; --days 1 to 30
  revoke <jti>                          revoke a pass and publish the owner record
  devices                               the devices and their board records: the enrolled ones, or in issuer
                                        mode the ones your rule covers as the issuer holds them
  import                                issuer mode, once, on the machine that held the owner key: send its passes
                                        and revocations (never the owner key) to the issuer, so that the issuer
                                        publishes above its owner record and can revoke its passes
  member add <email> [--devices all|a,b] [--kinds info,exec] [--days 7] [--no-add]
                                        issuer mode: make the person a member: their user (Google sign-in under
                                        that email) and their rule; by default every device, info and exec,
                                        passes up to 7 days (1 to 30), and they may add devices; for a member
                                        already added, a narrower rule revokes their live passes wider than it
  member list                           issuer mode: the members and their rules
  member remove <email>                 issuer mode: delete the member's rule and the devices they added, then
                                        revoke their live passes
  link                                  issuer mode: print the sign-in link to give the members
user (a person or an agent, on macOS, Linux or Windows):
  use <bundle>|-                        keep a bundle in this machine's store as the default user; - reads stdin
  status [--sender NAME]                the issuer and my membership, who I am, what my pass allows, which
                                        devices are online
  info <device> [--sender NAME]         the device's system facts
  exec <device> [--timeout-s 60] [--sender NAME] -- <command>
                                        run a shell command on the device as root; logged in to an issuer, a
                                        member with no pass naming the device gets one by the rule first
  update <device> [--version vX.Y.Z | --download-url URL --sha256 HEX] [--wait 5m] [--sender NAME]
                                        update the device's node through exec, by default to this binary's
                                        release: the device downloads the binary for its OS and arch, checks
                                        its sha256 and runs its upgrade, which puts the install before back
                                        when the new node is not healthy; exit 1 when it did so or --wait ran
                                        out, with the end of the device's upgrade log
  rollback <device> [--wait 5m] [--sender NAME]
                                        put back the install the device ran before its last update (a second
                                        rollback returns to the newer one)
  login [<sign-in link>] [--provider google|github]
                                        log in through the browser (OAuth PKCE, redirect to 127.0.0.1:53682);
                                        a sign-in link (device-access link prints it) is kept in the config dir
                                        for the later commands; with a second factor it asks the
                                        authenticator's code; the session is kept in this machine's store
  login [<sign-in link>] --password [--email E]
                                        log in with an email and password: the email from --email or one line
                                        of stdin, then the password as one line of stdin (on a terminal it
                                        shows as typed: pipe it in to hide it), then the code as above
  mfa enroll                            issuer mode: add a TOTP second factor: prints its otpauth URI and secret
                                        for an authenticator app, asks one code; from then on the owner's
                                        commands need a login with its code
  logout                                revoke the passes this machine got from the issuer, then delete them
                                        and that session from the store (Supabase Auth ends the session only
                                        when its tokens expire); a kept sign-in link stays
  request <device>,..|'*' [--kinds info] [--days 1] [--agent NAME]
                                        issuer mode: get a pass by your rule now, for this machine's own key
                                        (one per agent name: --agent gets <you>_<agent> a key and pass of its
                                        own); it becomes the default user; outside your rule it is refused,
                                        naming the member add that would widen the rule. info and exec get
                                        a pass by your rule by themselves
issuer mode, a group (without these and without a kept sign-in link: the local mode, the owner key on this machine):
  DEVICE_ACCESS_ISSUER                  the project URL https://<ref>.supabase.co, which wins over a kept sign-in
                                        link; the issuer holds the owner key: init refuses, and add, enroll,
                                        remove, pass and revoke go through it
  DEVICE_ACCESS_ISSUER_KEY              the project's publishable key, sent as apikey; required with it
  DEVICE_ACCESS_ISSUER_TOKEN            optional: an access token used instead of the session of login (CI)
device (Linux with systemd, macOS, Windows; as root, or Administrator on Windows):
  join [<code>|<invite>|-] [--gateways URL,..]
                                        install the node as a service (systemd, launchd, Windows service);
                                        with no code or invite, or with -, it is read from stdin (asked for on
                                        a terminal), not from the arguments; a code's record is read through
                                        --gateways
  check                                 the service, the node key, the board record, the relays
  run [--env-file PATH]                 the node itself, what the service starts; --env-file sets node.env's
                                        lines in the environment first (launchd, Windows)
  uninstall [--purge]                   remove it; --purge also the state and the node key
  upgrade --binary PATH [--wait 2m] [--detach]
                                        replace the installed node with the binary (update sends this): stop
                                        the service, snapshot the install to <state dir>.prev, install, start,
                                        and put the snapshot back when the new node is not healthy within
                                        --wait; exit 1 rolled back, 2 when the node before did not come back
                                        either; --detach runs it outside the node's service and returns
  upgrade --rollback [--wait 2m] [--detach]
                                        swap the install with that snapshot (rollback sends this)
  version
`

// command is one command: the heading of usage it stands under ("owner", "user" or "device") and its function.
type command struct {
	role string
	run  func(e *env, args []string) error
}

// commands is every command by its name, as the issuer's ROUTES table (handlers.ts) is every route by its path.
// cli/dispatch_test.go checks that usage lists exactly these, each under its role's heading.
var commands = map[string]command{
	// The functions are in owner.go, member's in member.go.
	"init":    {"owner", runInit},
	"add":     {"owner", runAdd},
	"enroll":  {"owner", runEnroll},
	"remove":  {"owner", runRemove},
	"pass":    {"owner", runPass},
	"revoke":  {"owner", runRevoke},
	"devices": {"owner", runDevices},
	"import":  {"owner", runImport},
	"member":  {"owner", runMember},
	"link":    {"owner", runLink},
	// In user.go.
	"use":     {"user", runUse},
	"status":  {"user", runStatus},
	"info":    {"user", runInfo},
	"exec":    {"user", runExec},
	"login":   {"user", runLogin},
	"mfa":     {"user", runMFA},
	"logout":  {"user", runLogout},
	"request": {"user", runRequest},
	// In update.go.
	"update":   {"user", runUpdate},
	"rollback": {"user", runRollback},
	// In device.go.
	"join":      {"device", runJoin},
	"check":     {"device", runCheck},
	"run":       {"device", runNode},
	"uninstall": {"device", runUninstall},
	"upgrade":   {"device", runUpgrade},
	"version":   {"device", runVersion},
}

// env is what a command works with. A device's command gets only out: a device has no store, board or issuer
// configured.
type env struct {
	store Store
	board *board
	known knownDevices
	iss   *issuer // nil in the local mode
	out   *output
}

// output writes results to stdout and explanations to stderr, so that `$(device-access pass ...)` is the bundle.
type output struct{ stdout, stderr io.Writer }

func (o *output) print(text string) { fmt.Fprintln(o.stdout, text) }

func (o *output) say(format string, args ...any) { fmt.Fprintf(o.stderr, format+"\n", args...) }

// Main runs one command and returns its exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	out := &output{stdout: stdout, stderr: stderr}
	err := dispatch(args[0], args[1:], out)
	var code exitCode
	switch {
	case err == nil:
		return 0
	case errors.As(err, &code):
		return int(code)
	case errors.Is(err, errUsage):
		fmt.Fprint(stderr, usage)
		return 2
	}
	out.say("device-access: %v", err)
	if args[0] == "exec" {
		return execFailed
	}
	return 1
}

var errUsage = errors.New("usage")

// exitCode ends the command with this exit code and says nothing more: exec ends so with the device's exit code.
type exitCode int

func (c exitCode) Error() string { return fmt.Sprintf("exit code %d", int(c)) }

// dispatch runs the command of the table. Every command that is not a device's, an unknown one too, first opens the
// store, the board, the known devices and the issuer, so that a bad configuration is the error, not the usage.
func dispatch(name string, args []string, out *output) error {
	c, found := commands[name]
	if found && c.role == "device" {
		return c.run(&env{out: out}, args)
	}
	e, err := openEnv(out)
	if err != nil {
		return err
	}
	if !found {
		return errUsage
	}
	return c.run(e, args)
}

func openEnv(out *output) (*env, error) {
	store, err := openStore()
	if err != nil {
		return nil, err
	}
	b, err := openBoard()
	if err != nil {
		return nil, err
	}
	known, err := openKnownDevices()
	if err != nil {
		return nil, err
	}
	iss, err := openIssuer(store)
	if err != nil {
		return nil, err
	}
	return &env{store: store, board: b, known: known, iss: iss, out: out}, nil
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
