package node

const (
	serviceName     = "device-access-node.service"
	unitFile        = "/etc/systemd/system/" + serviceName
	installedBinary = "/usr/local/bin/device-access"
	configDir       = "/etc/device-access"
	envFile         = configDir + "/node.env"
	installStateDir = "/var/lib/device-access"
)

var installed = installPaths{
	binary: installedBinary, configDir: configDir, envFile: envFile, stateDir: installStateDir,
	// The .tmp files are what a join cut by a crash leaves (atomicfile.Write).
	removed: []string{configDir, installedBinary, installedBinary + ".tmp", installedBinary + ".new", installedBinary + ".new.tmp", unitFile + ".tmp"},
	purged:  append([]string{installStateDir}, upgradeDirs(installStateDir)...),
	owned:   []string{installedBinary, unitFile, configDir, installStateDir},
}
