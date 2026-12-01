package node

const (
	serviceName     = "device-access-node"
	plistFile       = "/Library/LaunchDaemons/" + serviceName + ".plist"
	installedBinary = "/usr/local/bin/device-access"
	configDir       = "/etc/device-access"
	envFile         = configDir + "/node.env"
	installStateDir = "/var/db/device-access"
	logFile         = "/var/log/device-access.log"
)

var installed = installPaths{
	binary: installedBinary, configDir: configDir, envFile: envFile, stateDir: installStateDir,
	// The .tmp files are what a join cut by a crash leaves (atomicfile.Write).
	removed: []string{configDir, installedBinary, installedBinary + ".tmp", installedBinary + ".new", installedBinary + ".new.tmp", plistFile + ".tmp"},
	purged:  append([]string{installStateDir, logFile}, upgradeDirs(installStateDir)...),
	// The log stays out, so that across an upgrade and a restore it still shows why a new node failed.
	owned: []string{installedBinary, plistFile, configDir, installStateDir},
}
