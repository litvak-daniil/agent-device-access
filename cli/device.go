package cli

import (
	"errors"
	"flag"
	"io"
	"os"
	"time"

	"github.com/litvak-daniil/agent-device-access/node"
)

// The flag sets of the device's commands; the usage names exactly their flags (dispatch_test.go checks it).

func deviceFlags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func dirFlags(name string) (*flag.FlagSet, *string) {
	flags := deviceFlags(name)
	return flags, flags.String("dir", node.DefaultDir, "")
}

func joinFlags() (*flag.FlagSet, *node.JoinOptions) {
	flags := deviceFlags("join")
	opts := &node.JoinOptions{}
	flags.StringVar(&opts.Dir, "dir", node.DefaultDir, "")
	flags.BoolVar(&opts.NoService, "no-service", false, "")
	flags.StringVar(&opts.HealthAddr, "health-addr", node.DefaultHealthAddr, "")
	return flags, opts
}

func uninstallFlags() (*flag.FlagSet, *bool) {
	flags := deviceFlags("uninstall")
	return flags, flags.Bool("purge", false, "")
}

type upgradeOptions struct {
	binary   string
	rollback bool
	wait     time.Duration
	detach   bool
}

func upgradeFlags() (*flag.FlagSet, *upgradeOptions) {
	flags := deviceFlags("upgrade")
	opts := &upgradeOptions{}
	flags.StringVar(&opts.binary, "binary", "", "")
	flags.BoolVar(&opts.rollback, "rollback", false, "")
	flags.DurationVar(&opts.wait, "wait", node.DefaultUpgradeWait, "")
	flags.BoolVar(&opts.detach, "detach", false, "")
	return flags, opts
}

// run [--dir D]: the node itself, what the service starts.
func runNode(_ *env, args []string) error {
	flags, dir := dirFlags("run")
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
	flags, opts := joinFlags()
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	if stdinIsTerminal() {
		return errors.New("join - reads the invite from stdin: paste the line device-access add printed, which pipes it in")
	}
	return node.Join(os.Stdin, e.out.print, *opts)
}

// check [--dir D]
func runCheck(e *env, args []string) error {
	flags, dir := dirFlags("check")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	return node.Check(*dir, e.out.print)
}

// uninstall [--purge]
func runUninstall(e *env, args []string) error {
	flags, purge := uninstallFlags()
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return errUsage
	}
	return node.Uninstall(*purge, e.out.print)
}

// Exit 0: the new install runs; 1: it rolled back or failed before any change; 2: the old install did not come back.
func runUpgrade(e *env, args []string) error {
	flags, opts := upgradeFlags()
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 || (opts.binary != "") == opts.rollback || opts.wait <= 0 {
		return errUsage
	}
	var err error
	if opts.rollback {
		err = node.Rollback(opts.wait, opts.detach)
	} else {
		err = node.Upgrade(opts.binary, opts.wait, opts.detach)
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
