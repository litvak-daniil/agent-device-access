package node

const (
	serviceName     = "device-access-node.service"
	unitFile        = "/etc/systemd/system/" + serviceName
	installedBinary = "/usr/local/bin/device-access"
	// Where older installs put the binary; a join or an uninstall removes it.
	legacyBinary    = "/usr/local/bin/device-access-node"
	configDir       = "/etc/device-access"
	envFile         = configDir + "/node.env"
	installStateDir = "/var/lib/device-access"
)

var installed = installPaths{
	binary: installedBinary, configDir: configDir, envFile: envFile, stateDir: installStateDir,
	earlier: legacyBinary,
	// The .tmp files are what a join cut by a crash leaves (atomicfile.Write).
	removed: []string{configDir, installedBinary, installedBinary + ".tmp", installedBinary + ".new", installedBinary + ".new.tmp", unitFile + ".tmp", legacyBinary, legacyBinary + ".tmp"},
	purged:  append([]string{installStateDir}, upgradeDirs(installStateDir)...),
	// An older install runs legacyBinary from the same unit, so a snapshot holds both binaries.
	owned: []string{installedBinary, legacyBinary, unitFile, configDir, installStateDir},
}
