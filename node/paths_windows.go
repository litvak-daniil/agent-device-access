package node

import (
	"os"
	"path/filepath"
)

// Everything but the binary goes in one directory under %ProgramData% that only SYSTEM and Administrators may open.
const serviceName = "device-access-node"

var installed = windowsPaths(os.Getenv("ProgramData"), os.Getenv("ProgramFiles"))

// A Windows service has no stderr: the node logs to <dir>\node.log.
const logName = "node.log"

var logFile = filepath.Join(installed.stateDir, logName)

func windowsPaths(programData, programFiles string) installPaths {
	dataDir := filepath.Join(programData, "device-access")
	binaryDir := filepath.Join(programFiles, "device-access")
	return installPaths{
		binary: filepath.Join(binaryDir, "device-access.exe"), stateDir: dataDir,
		// Uninstall keeps the node key, the answers, the journal and the log.
		removed: []string{binaryDir, filepath.Join(dataDir, configFile), filepath.Join(dataDir, loginFile)},
		purged:  append([]string{dataDir}, upgradeDirs(dataDir)...),
		// The service's definition lives in the service manager, not in a file, and is the same for every version.
		owned: []string{filepath.Join(binaryDir, "device-access.exe"), dataDir},
	}
}
