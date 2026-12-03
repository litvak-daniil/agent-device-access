package node

import "path/filepath"

const (
	serviceName     = "device-access-node"
	plistFile       = "/Library/LaunchDaemons/" + serviceName + ".plist"
	installedBinary = "/Library/PrivilegedHelperTools/device-access"
	installStateDir = "/var/db/device-access"
	logFile         = "/var/log/device-access.log"
)

var installed = installPaths{
	binary: installedBinary, stateDir: installStateDir,
	removed: []string{installedBinary, installedBinary + ".new",
		filepath.Join(installStateDir, configFile), filepath.Join(installStateDir, loginFile)},
	purged: append([]string{installStateDir, logFile}, upgradeDirs(installStateDir)...),
}
