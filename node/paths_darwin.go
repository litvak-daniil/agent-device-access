package node

// Where join puts the node on macOS, and what the launchd job is called (service_darwin.go starts it). The binary and
// the config as on Linux; the state in /var/db, where macOS keeps the data of system daemons; the log in /var/log.
const (
	serviceName     = "device-access-node" // the job's label
	plistFile       = "/Library/LaunchDaemons/" + serviceName + ".plist"
	installedBinary = "/usr/local/bin/device-access"
	configDir       = "/etc/device-access"
	envFile         = configDir + "/node.env"
	installStateDir = "/var/db/device-access"
	logFile         = "/var/log/device-access.log"
)

var installed = installPaths{
	binary: installedBinary, configDir: configDir, envFile: envFile, stateDir: installStateDir,
	// The .tmp files are what a join cut by a crash leaves next to the binary and the plist (atomicfile.Write).
	removed: []string{configDir, installedBinary, installedBinary + ".tmp", installedBinary + ".new", installedBinary + ".new.tmp", plistFile + ".tmp"},
	purged:  append([]string{installStateDir, logFile}, upgradeDirs(installStateDir)...),
	// The log stays out: it goes on across an upgrade and a restore, so that it shows why a new node failed.
	owned: []string{installedBinary, plistFile, configDir, installStateDir},
}
