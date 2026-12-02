package cli

import (
	"errors"
	"flag"
	"io"
	"os"

	"github.com/litvak-daniil/agent-device-access/node"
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

// The invite comes only on stdin (`join -`): the arguments stand in /proc/<pid>/cmdline, which every local user reads.
func runJoin(_ *env, args []string) error {
	if len(args) != 1 || args[0] != "-" {
		return errUsage
	}
	if stdinIsTerminal() {
		return errors.New("join - reads the invite from stdin: paste the line device-access add printed, which pipes it in")
	}
	return node.Join(os.Stdin)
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
