package node

// Where join puts the node on Linux, and what the systemd unit is called (service_linux.go starts it).
const (
	serviceName     = "device-access-node.service"
	unitFile        = "/etc/systemd/system/" + serviceName
	installedBinary = "/usr/local/bin/device-access"
	// legacyBinary is where the node of 16b7710 (the Python CLI's v3) installed itself; a join or an uninstall of this
	// binary removes it, so that an old install leaves nothing behind.
	legacyBinary    = "/usr/local/bin/device-access-node"
	configDir       = "/etc/device-access"
	envFile         = configDir + "/node.env"
	installStateDir = "/var/lib/device-access"
)

var installed = installPaths{
	binary: installedBinary, configDir: configDir, envFile: envFile, stateDir: installStateDir,
	earlier: legacyBinary,
	// The .tmp files are what a join cut by a crash leaves next to the binary and the unit (atomicfile.Write).
	removed: []string{configDir, installedBinary, installedBinary + ".tmp", installedBinary + ".new", installedBinary + ".new.tmp", unitFile + ".tmp", legacyBinary, legacyBinary + ".tmp"},
	purged:  append([]string{installStateDir}, upgradeDirs(installStateDir)...),
	// The node of 16b7710 has the same unit, node.env and state, but its binary is legacyBinary and the unit runs that.
	owned: []string{installedBinary, legacyBinary, unitFile, configDir, installStateDir},
}
