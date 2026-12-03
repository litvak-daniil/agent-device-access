// Package cli is the command line of the owner, a member and the device (CONTRACT.md, "The CLI").
// Exit codes: 0 done, 1 error, 2 usage; exec ends with the device's code, or 255 for any other failure, as ssh does.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/litvak-daniil/agent-device-access/hub"
)

const execFailed = 255

const usage = `usage: device-access <command> ...

A member starts with: login <hub link>, then exec <device> -- <command>.
The owner starts with: login <hub link>, add <device>, then member add <email> --devices <device>.
Every command in detail: docs/reference.md, https://github.com/litvak-daniil/agent-device-access

everyone:
  login [<hub link>] [--provider google|github]
  login --password [--email E] [<hub link>]   the email, the password and a TOTP code: one line each of stdin
  mfa enroll                            add a second factor (TOTP)
  logout
  status                                who you are, your kinds and your devices
  devices                               your devices, with when each last took an order
  info <device> [--agent NAME]
  exec <device> [--timeout-s 60] [--agent NAME] -- <command>
  version
owner:
  add <device> [--kinds info,exec] [--os linux|macos|windows] [--arch A | --download-url URL] [--sha256 HEX]
  remove <device>
  member add <email> --devices a,b|'*' [--kinds info,exec] [--name NAME] [--password-stdin]
  member remove <email>
  member list
  link                                  print the hub link for the members
  update <device> [--version vX.Y.Z | --download-url URL --sha256 HEX | --rollback] [--wait 5m]
device (as root, or Administrator on Windows; join --no-service and run need only the right to write D):
  join - [--dir D] [--no-service] [--health-addr 127.0.0.1:7701]   the invite on stdin, as the line add prints pipes it
  run [--dir D]                         the node itself, what the service starts
  check [--dir D]                       PASS or FAIL for the service, the node key, /health and hub_up
  uninstall [--purge]                   --purge removes D too, with the node key
  upgrade --binary PATH [--wait 2m] [--detach]
  upgrade --rollback [--wait 2m] [--detach]
  D, the state directory: /var/lib/device-access on Linux, /var/db/device-access on macOS, %ProgramData%\device-access on Windows
environment:
  DEVICE_ACCESS_HUB                     the hub link; wins over the one login <hub link> kept
  DEVICE_ACCESS_EMAIL, DEVICE_ACCESS_PASSWORD   an agent's login, used when no session of that email is kept
`

// The device's commands open no store and read no hub link.
var deviceCommands = map[string]func(*env, []string) error{
	"join":      runJoin,
	"run":       runNode,
	"check":     runCheck,
	"uninstall": runUninstall,
	"upgrade":   runUpgrade,
	"version":   runVersion,
}

var commands = map[string]func(*env, []string) error{
	"login":   runLogin,
	"mfa":     runMFA,
	"logout":  runLogout,
	"status":  runStatus,
	"info":    runInfo,
	"exec":    runExec,
	"add":     runAdd,
	"remove":  runRemove,
	"devices": runDevices,
	"member":  runMember,
	"link":    runLink,
	"update":  runUpdate,
}

// A device's command gets only out.
type env struct {
	store Store
	link  hub.Link // URL is "" when no hub link is configured
	out   *output
}

// Results go to stdout and explanations to stderr, so that $(device-access link) is the link. Both drop control and
// format characters, which a text from the hub could carry to the terminal; exec's and info's output is the device's
// and goes to stdout as it is.
type output struct{ stdout, stderr io.Writer }

func (o *output) print(text string) { fmt.Fprintln(o.stdout, withoutControls(text)) }

func (o *output) say(format string, args ...any) {
	fmt.Fprintln(o.stderr, withoutControls(fmt.Sprintf(format, args...)))
}

func withoutControls(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text)
}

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

// Every other command, an unknown one too, opens the store and the hub link first: a bad configuration beats the
// usage error.
func dispatch(name string, args []string, out *output) error {
	if run, found := deviceCommands[name]; found {
		return run(&env{out: out}, args)
	}
	e, err := openEnv(out)
	if err != nil {
		return err
	}
	run, found := commands[name]
	if !found {
		return errUsage
	}
	return run(e, args)
}

// positional takes the first argument as the command's object and the flags after it.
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

// commaList is the items of "a,b", without empty ones.
func commaList(text string) []string {
	var items []string
	for _, item := range strings.Split(text, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}
