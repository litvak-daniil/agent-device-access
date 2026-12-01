package node

import (
	"os"
	"path/filepath"
)

// Everything but the binary goes in one directory under %ProgramData% that only SYSTEM and Administrators may open.
const serviceName = "device-access-node"

var installed = windowsPaths(os.Getenv("ProgramData"), os.Getenv("ProgramFiles"))

// A Windows service has no stderr.
var logFile = filepath.Join(installed.stateDir, "node.log")

func windowsPaths(programData, programFiles string) installPaths {
	dataDir := filepath.Join(programData, "device-access")
	binaryDir := filepath.Join(programFiles, "device-access")
	env := filepath.Join(dataDir, "node.env")
	return installPaths{
		binary: filepath.Join(binaryDir, "device-access.exe"), configDir: dataDir, envFile: env, stateDir: dataDir,
		// Uninstall keeps the state and the log, as journald keeps the log on Linux.
		removed: []string{binaryDir, env, env + ".tmp"},
		purged:  append([]string{dataDir}, upgradeDirs(dataDir)...),
		// The service's definition lives in the service manager, not in a file, and is the same for every version.
		owned: []string{filepath.Join(binaryDir, "device-access.exe"), dataDir},
	}
}
