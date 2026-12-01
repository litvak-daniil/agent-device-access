// broken_candidate is the broken update candidate of tests/smoke/device_smoke.py, S8, the same on every OS: a node that
// installs but never becomes healthy. Its `upgrade` is the real build's, which is given this file as the binary to
// install; `version` says smoke-broken (what the upgrade checks the candidate with); anything else, `run` included,
// exits 1.
//
// Build it with the path of the real build (the second build of the smoke, the one an update installs):
//
//	go build -ldflags "-X main.realBuild=/path/to/device-access-next" -o dist/broken-candidate ./tests/smoke/broken_candidate
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// realBuild is set at build time: the path of the real build, which runs on the device where the candidate is installed.
var realBuild string

func main() {
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println("smoke-broken")
	case "upgrade":
		os.Exit(delegate(os.Args[1:]))
	default:
		os.Exit(1)
	}
}

// delegate runs the real build with the arguments and returns its exit code.
func delegate(args []string) int {
	if realBuild == "" {
		fmt.Fprintln(os.Stderr, "broken_candidate: built without -X main.realBuild=<the real build>")
		return 2
	}
	command := exec.Command(realBuild, args...)
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := command.Run()
	var exited *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exited):
		return exited.ExitCode()
	default:
		fmt.Fprintf(os.Stderr, "broken_candidate: run %s: %v\n", realBuild, err)
		return 2
	}
}
