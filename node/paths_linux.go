package node

import "path/filepath"

const (
	serviceName     = "device-access-node.service"
	unitFile        = "/etc/systemd/system/" + serviceName
	installedBinary = "/usr/local/bin/device-access"
	installStateDir = "/var/lib/device-access"
)

var installed = installPaths{
	binary: installedBinary, stateDir: installStateDir,
	removed: []string{installedBinary, installedBinary + ".new",
		filepath.Join(installStateDir, configFile), filepath.Join(installStateDir, loginFile)},
	purged: append([]string{installStateDir}, upgradeDirs(installStateDir)...),
	owned:  []string{installedBinary, unitFile, installStateDir},
}
