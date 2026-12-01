package cli

import (
	"errors"
	"flag"
	"io"
	"strings"

	"github.com/litvak-daniil/agent-device-access/node"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// launchd and the Windows service manager give the --env-file; systemd sets the environment itself.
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

// Without an argument the invite is read from stdin, so the short code never stands in /proc/<pid>/cmdline.
func runJoin(e *env, args []string) error {
	invite, gatewayList, err := parseJoin(args)
	if err != nil {
		return err
	}
	codeGateways := wire.CommaList(gatewayList)
	if err := wire.CheckURLs("--gateways", codeGateways, "http://", "https://"); err != nil {
		return err
	}
	if invite == "" {
		if invite, err = inviteFromStdin(e.out); err != nil {
			return err
		}
	}
	return node.Join(invite, codeGateways)
}

func parseJoin(args []string) (invite, gateways string, err error) {
	if len(args) > 0 && (args[0] == "-" || !strings.HasPrefix(args[0], "-")) {
		invite, args = args[0], args[1:]
	}
	flags := flag.NewFlagSet("join", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	list := flags.String("gateways", strings.Join(wire.PublicGateways, ","), "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return "", "", errUsage
	}
	return invite, *list, nil
}

func inviteFromStdin(out *output) (string, error) {
	if !stdinIsTerminal() {
		return "-", nil
	}
	return newPrompt(out).line("the short code (or the invite) to join with:")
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

// Exit 0: the new install runs; 1: it rolled back or failed before any change; 2: the old install did not come back.
func runUpgrade(e *env, args []string) error {
	flags := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	binary := flags.String("binary", "", "")
	rollback := flags.Bool("rollback", false, "")
	wait := flags.Duration("wait", node.DefaultUpgradeWait, "")
	detach := flags.Bool("detach", false, "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 || (*binary != "") == *rollback || *wait <= 0 {
		return errUsage
	}
	var err error
	if *rollback {
		err = node.Rollback(*wait, *detach)
	} else {
		err = node.Upgrade(*binary, *wait, *detach)
	}
	if errors.Is(err, node.ErrRollbackFailed) {
		e.out.say("device-access: %v", err)
		return exitCode(2)
	}
	return err
}

func runVersion(e *env, _ []string) error {
	e.out.print(node.Version)
	return nil
}
