// broken_candidate is the smoke's S8 update candidate that never becomes healthy: only `upgrade` runs the real build.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// realBuild is set by -ldflags "-X main.realBuild=<path>": the real build on the device.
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
