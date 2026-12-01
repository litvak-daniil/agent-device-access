package node

import (
	"os"
	"path/filepath"
)

// Where join puts the node on Windows, and what the service is called (service_windows.go starts it): the binary
// under %ProgramFiles%, everything else in one directory under %ProgramData%, which only SYSTEM and Administrators
// may open (privateDir): node.env, the log, and the state with the node key.
const serviceName = "device-access-node"

var installed = windowsPaths(os.Getenv("ProgramData"), os.Getenv("ProgramFiles"))

// logFile is where the service writes the node's log: a Windows service has no stderr.
var logFile = filepath.Join(installed.stateDir, "node.log")

// windowsPaths is the layout under the two folders; requireAdmin refuses when either variable is unset.
func windowsPaths(programData, programFiles string) installPaths {
	dataDir := filepath.Join(programData, "device-access")
	binaryDir := filepath.Join(programFiles, "device-access")
	env := filepath.Join(dataDir, "node.env")
	return installPaths{
		binary: filepath.Join(binaryDir, "device-access.exe"), configDir: dataDir, envFile: env, stateDir: dataDir,
		// uninstall keeps the state and the log, as journald keeps the log on Linux; --purge removes the directory.
		removed: []string{binaryDir, env, env + ".tmp"},
		purged:  append([]string{dataDir}, upgradeDirs(dataDir)...),
		// The service's definition lives in the service manager, not in a file: every version so far writes the same
		// one (startService), so a snapshot holds the binary and the directory with node.env, the state and the log.
		owned: []string{filepath.Join(binaryDir, "device-access.exe"), dataDir},
	}
}
