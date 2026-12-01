package cli

import (
	"flag"
	"io"
	"strings"

	"github.com/litvak-daniil/agent-device-access/node"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// runDevice runs a device's command (Linux with systemd, as root). None of them opens the owner's store, the board or
// the issuer: a device has none of them configured.
func runDevice(command string, args []string, out *output) error {
	switch command {
	case "run":
		node.Run()
		return nil
	case "join":
		return runJoin(args)
	case "check":
		if len(args) != 0 {
			return errUsage
		}
		return node.Check()
	case "uninstall":
		purge := len(args) == 1 && args[0] == "--purge"
		if len(args) > 1 || (len(args) == 1 && !purge) {
			return errUsage
		}
		return node.Uninstall(purge)
	case "version":
		out.print(node.Version)
		return nil
	}
	return errUsage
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
