// device-access: an agent's hand on remote devices. One binary for the owner, the users and the device.
package main

import (
	"os"

	"github.com/litvak-daniil/agent-device-access/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
