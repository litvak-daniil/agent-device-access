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
	"slices"
	"strings"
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
  remove <device>                       take a device off the list passes are signed for (the issuer's, and
                                        this machine's); it keeps running until uninstall runs on it, and a
                                        pass granted before keeps working on it until it expires
  pass <user> --devices a,b [--kinds info,exec] [--days 7]
                                        print the user's bundle, a secret like an API key
  revoke <jti>                          revoke a pass and publish the owner record
  devices                               the devices and their board records: the enrolled ones, or in issuer
                                        mode the ones your rule covers as the issuer holds them
  approve [<id>]                        issuer mode: list the requests that wait for approval, or approve one
  import                                issuer mode, once, on the Mac that held the owner key: send its passes
                                        and revocations (never the owner key) to the issuer, so that the issuer
                                        publishes above its owner record and can revoke its passes
  member add <email> [--devices all|a,b] [--kinds info,exec] [--days 7] [--no-add]
                                        issuer mode: make the person a member: their user (Google sign-in under
                                        that email) and their rule; by default every device, info and exec,
                                        passes up to 7 days, and they may add devices
  member list                           issuer mode: the members and their rules
  member remove <email>                 issuer mode: delete the member's rule and revoke their live passes
  link                                  issuer mode: print the lab link to give the members
user (a Claude, a Codex, a person):
  use <bundle>|-                        keep a bundle in this machine's store as the default user; - reads stdin
  status [--sender NAME]                the issuer and my membership, who I am, what my pass allows, which
                                        devices are online
  info <device> [--sender NAME]         the device's system facts
  exec <device> [--timeout-s 60] [--sender NAME] -- <command>
                                        run a shell command on the device as root; logged in to an issuer, a
                                        member with no pass naming the device gets one by the rule first
  login [<lab link>] [--provider google|github]
                                        log in through the browser (OAuth PKCE, redirect to 127.0.0.1:53682);
                                        a lab link (device-access link prints it) is kept in the config dir
                                        for the later commands; with a second factor it asks the
                                        authenticator's code; the session is kept in this machine's store
  login [<lab link>] --password [--email E]
                                        log in with an email and password: the email from --email or one line
                                        of stdin, then the password as one line of stdin (on a terminal it
                                        shows as typed: pipe it in to hide it), then the code as above
  mfa enroll                            issuer mode: add a TOTP second factor: prints its otpauth URI and secret
                                        for an authenticator app, asks one code; from then on the owner's
                                        commands need a login with its code
  logout                                delete that session from the store (Supabase Auth ends it only when
                                        its tokens expire); a kept lab link stays
  request <device>,..|'*' [--kinds info] [--days 1] [--agent NAME]
                                        issuer mode: ask for a pass for this machine's own key (one per
                                        agent name, so the same name again replaces the kept pass); a pass
                                        comes back and becomes the default user, or the request waits for the
                                        owner's approval: its id on stdout, exit 1; then run it again. info
                                        and exec send the same request again once half the pass's life is gone
issuer mode (neither of these nor a kept lab link is the local mode, the owner key on this machine):
  DEVICE_ACCESS_ISSUER                  the project URL https://<ref>.supabase.co, which wins over a kept lab
                                        link; the issuer holds the owner key: init refuses, and add, enroll,
                                        remove, pass and revoke go through it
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

// The commands of each role, as usage names them. dispatch routes by these lists, and the role's function has a case
// for each name; cli/dispatch_test.go checks both against usage.
var (
	ownerCommands  = []string{"init", "add", "enroll", "remove", "pass", "revoke", "devices", "approve", "import", "member", "link"}
	userCommands   = []string{"use", "status", "info", "exec", "login", "mfa", "logout", "request"}
	deviceCommands = []string{"join", "check", "run", "uninstall", "version"}
)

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

// dispatch routes the command to its role: runDevice (device.go), runOwner (owner.go) or runUser (user.go). Every
// command that is not a device's, an unknown one too, first opens the store, the board, the known devices and the
// issuer, so that a bad configuration is the error, not the usage.
func dispatch(command string, args []string, out *output) (int, error) {
	if slices.Contains(deviceCommands, command) {
		return 0, runDevice(command, args, out)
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
	switch {
	case slices.Contains(ownerCommands, command):
		return 0, runOwner(openOwner(store, known, b, out, iss), command, args)
	case slices.Contains(userCommands, command):
		return runUser(store, b, iss, command, args, out)
	}
	return 0, errUsage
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
