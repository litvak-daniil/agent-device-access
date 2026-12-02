// Package cli is the command line of the owner, a user and the device (ARCHITECTURE.md has the paths).
// Exit codes: 0 done, 1 error, 2 usage; exec ends with the device's code, or 255 when it failed (as ssh(1)).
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
The owner starts with: add <device>, then member add <email> or pass <user> --devices <device>.
Every command in detail: docs/reference.md, https://github.com/litvak-daniil/agent-device-access

owner (on the owner's computer):
  add <device> [--os linux|macos|windows] [--arch A | --download-url URL [--sha256 HEX]] [--kinds info,exec] [--relays wss://..] [--wait 10m]
  enroll <device>                       pin a device that joined after add stopped waiting
  remove <device>                       sign no new pass for the device
  pass <user> --devices a,b [--kinds info,exec] [--days 7]
  revoke <pass id>
  devices
  import                                issuer mode, once: send this machine's passes and revocations
  member add <email> [--devices all|a,b] [--kinds info,exec] [--days 1] [--no-add]
  member list
  member remove <email>
  link                                  print the sign-in link for the members
user (a person or an agent):
  use <bundle>|-                        keep a bundle as the default user; - reads it from stdin
  status [--sender NAME]
  info <device> [--sender NAME]
  exec <device> [--timeout-s 60] [--sender NAME] -- <command>
  update <device> [--version vX.Y.Z | --download-url URL --sha256 HEX] [--wait 5m] [--sender NAME]
  rollback <device> [--wait 5m] [--sender NAME]
  login [<sign-in link>] [--provider google|github]
  login [<sign-in link>] --password [--email E]
  mfa enroll                            add a second factor (TOTP)
  logout                                delete this machine's passes, keys and session
  request <device>,..|'*' [--kinds info] [--days 1] [--agent NAME]
issuer mode (without these and without a kept sign-in link: the local mode, the owner key on this machine):
  DEVICE_ACCESS_ISSUER                  the project URL https://<ref>.supabase.co
  DEVICE_ACCESS_ISSUER_KEY              its publishable key
  DEVICE_ACCESS_ISSUER_TOKEN            optional: an access token instead of login (CI)
device (as root, or Administrator on Windows):
  join [<code>|<invite>|-] [--gateways URL,..]
  check
  run [--env-file PATH]                 the node itself, what the service starts
  uninstall [--purge]
  upgrade --binary PATH [--wait 2m] [--detach]
  upgrade --rollback [--wait 2m] [--detach]
  version
`

type command struct {
	role string
	run  func(e *env, args []string) error
}

var commands = map[string]command{
	"add":       {"owner", runAdd},
	"enroll":    {"owner", runEnroll},
	"remove":    {"owner", runRemove},
	"pass":      {"owner", runPass},
	"revoke":    {"owner", runRevoke},
	"devices":   {"owner", runDevices},
	"import":    {"owner", runImport},
	"member":    {"owner", runMember},
	"link":      {"owner", runLink},
	"use":       {"user", runUse},
	"status":    {"user", runStatus},
	"info":      {"user", runInfo},
	"exec":      {"user", runExec},
	"login":     {"user", runLogin},
	"mfa":       {"user", runMFA},
	"logout":    {"user", runLogout},
	"request":   {"user", runRequest},
	"update":    {"user", runUpdate},
	"rollback":  {"user", runRollback},
	"join":      {"device", runJoin},
	"check":     {"device", runCheck},
	"run":       {"device", runNode},
	"uninstall": {"device", runUninstall},
	"upgrade":   {"device", runUpgrade},
	"version":   {"device", runVersion},
}

// A device's command gets only out: a device has no store, board or issuer configured.
type env struct {
	store Store
	board *board
	known knownDevices
	iss   *issuer // nil in the local mode
	out   *output
}

// Results go to stdout and explanations to stderr, so that $(device-access pass ...) is the bundle.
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

type exitCode int

func (c exitCode) Error() string { return fmt.Sprintf("exit code %d", int(c)) }

// Every non-device command, an unknown one too, opens its config first: a bad configuration beats the usage error.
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
