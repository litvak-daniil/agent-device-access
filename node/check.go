package node

import (
	"fmt"
	"path/filepath"
)

// Check prints one PASS or FAIL line each for the service, the node key, /health and hub_up, and returns an error when
// one failed.
func Check(dir string, print func(string)) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	failed := 0
	report := func(ok bool, format string, args ...any) {
		mark := "PASS"
		if !ok {
			mark, failed = "FAIL", failed+1
		}
		print(mark + " " + fmt.Sprintf(format, args...))
	}

	running, line := serviceState()
	report(running, "%s", line)

	nodeKey := ""
	if priv, err := readNodeKey(dir); err != nil {
		report(false, "node key: %v; join makes it", err)
	} else {
		nodeKey = publicKeyText(priv)
		report(true, "node key %s (%s)", nodeKey, filepath.Join(dir, nodeKeyFile))
	}

	cfg, err := loadConfig(dir)
	addr := cfg.HealthAddr
	if err != nil {
		addr = DefaultHealthAddr
	}
	health, healthErr := readHealth(addr)
	switch {
	case err != nil:
		report(false, "/health: %v", err)
	case healthErr != nil:
		report(false, "/health on %s: %v", addr, healthErr)
	default:
		report(health.Name == cfg.Name && health.NodeKey == nodeKey, "/health on %s answers as %s with node key %s, node %s",
			addr, health.Name, health.NodeKey, health.Version)
	}
	report(healthErr == nil && health.HubUp, "hub_up %v: the node's Realtime channel to the hub", health.HubUp)

	if failed > 0 {
		return fmt.Errorf("%d checks failed; see: %s", failed, logTail)
	}
	return nil
}
