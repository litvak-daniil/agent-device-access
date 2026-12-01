package node

import (
	"encoding/json"
	"os"
	"runtime"
	"syscall"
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

// systemInfoText is the JSON text of systemInfo; platformFacts lives in info_<os>.go.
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

// rootFreeMB is the space on "/" available to unprivileged users (what df shows as Avail), in MiB.
func rootFreeMB() *int64 {
	var stat syscall.Statfs_t
	if syscall.Statfs("/", &stat) != nil {
		return nil
	}
	free := int64(stat.Bavail) * int64(stat.Bsize) / mib
	return &free
}
