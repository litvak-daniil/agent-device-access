package node

import (
	"encoding/json"
	"os"
	"runtime"
)

const mib = 1 << 20

// systemInfo is the output of the `info` kind. A fact this system does not offer, or that cannot be read, is null.
type systemInfo struct {
	Hostname       *string  `json:"hostname"`
	OS             string   `json:"os"`
	Arch           *string  `json:"arch"`
	Kernel         *string  `json:"kernel"`
	UptimeS        *int64   `json:"uptime_s"`
	Load1          *float64 `json:"load1"`
	MemTotalMB     *int64   `json:"mem_total_mb"`
	MemAvailableMB *int64   `json:"mem_available_mb"`
	RootFreeMB     *int64   `json:"root_free_mb"`
	NodeVersion    string   `json:"node_version"`
}

// systemInfoText is the JSON text of systemInfo; platformFacts and rootFreeMB live in info_<os>.go (info_unix.go for
// rootFreeMB on Linux and macOS).
func systemInfoText() string {
	info := platformFacts()
	info.OS = runtime.GOOS
	info.NodeVersion = Version
	if hostname, err := os.Hostname(); err == nil {
		info.Hostname = &hostname
	}
	info.RootFreeMB = rootFreeMB()
	raw, err := json.Marshal(info)
	if err != nil {
		panic(err) // a struct of strings and numbers always marshals
	}
	return string(raw)
}
