package cli

import (
	"errors"
	"flag"
	"io"
	"os"

	"github.com/litvak-daniil/agent-device-access/node"
)

// run [--dir D]: the node itself, what the service starts.
func runNode(_ *env, args []string) error {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", node.DefaultDir, "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	node.Run(*dir)
	return nil
}

// join - [--dir D] [--no-service] [--health-addr A]. The invite comes only on stdin: the arguments stand in
// /proc/<pid>/cmdline, which every local user reads.
func runJoin(e *env, args []string) error {
	if len(args) == 0 || args[0] != "-" {
		return errUsage
	}
	flags := flag.NewFlagSet("join", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var opts node.JoinOptions
	flags.StringVar(&opts.Dir, "dir", node.DefaultDir, "")
	flags.BoolVar(&opts.NoService, "no-service", false, "")
	flags.StringVar(&opts.HealthAddr, "health-addr", node.DefaultHealthAddr, "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	if stdinIsTerminal() {
		return errors.New("join - reads the invite from stdin: paste the line device-access add printed, which pipes it in")
	}
	return node.Join(os.Stdin, e.out.print, opts)
}

// check [--dir D]
func runCheck(e *env, args []string) error {
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", node.DefaultDir, "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	return node.Check(*dir, e.out.print)
}

// uninstall [--purge]
func runUninstall(e *env, args []string) error {
	purge := len(args) == 1 && args[0] == "--purge"
	if len(args) > 1 || (len(args) == 1 && !purge) {
		return errUsage
	}
	return node.Uninstall(purge, e.out.print)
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
