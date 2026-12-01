package cli

import (
	"flag"
	"io"
	"strings"

	"github.com/litvak-daniil/agent-device-access/node"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// The device's commands (Linux with systemd, macOS, Windows; as root or Administrator). None of them opens the owner's
// store, the board or the issuer: a device has none of them configured, and e holds only the output.

// runNode reads `run [--env-file PATH]`: launchd and the Windows service manager give the file, systemd sets the
// environment itself.
func runNode(_ *env, args []string) error {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	envFile := flags.String("env-file", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	node.Run(*envFile)
	return nil
}

// runJoin reads `join <invite>|<code>|- [--gateways URL,..]`; "-" (the invite or the code on stdin) is not a flag.
func runJoin(_ *env, args []string) error {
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

func runCheck(_ *env, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	return node.Check()
}

func runUninstall(_ *env, args []string) error {
	purge := len(args) == 1 && args[0] == "--purge"
	if len(args) > 1 || (len(args) == 1 && !purge) {
		return errUsage
	}
	return node.Uninstall(purge)
}

func runVersion(e *env, _ []string) error {
	e.out.print(node.Version)
	return nil
}
