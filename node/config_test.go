package node

import (
	"slices"
	"strings"
	"testing"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// setEnvFile sets the variables of an env file in the test's environment, as the unit's EnvironmentFile= does: one
// NAME=value per line.
func setEnvFile(t *testing.T, text string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		name, value, _ := strings.Cut(line, "=")
		t.Setenv(name, value)
	}
}

// setJoinedEnv sets the variables join writes to node.env for an invite of the given kinds.
func setJoinedEnv(t *testing.T, r *rig, kinds []string) {
	t.Helper()
	invite, err := wire.OpenInvite(r.invite(map[string]any{"kinds": kinds}))
	if err != nil {
		t.Fatal(err)
	}
	setEnvFile(t, envText(invite))
}

// TestTheEnvFileJoinWritesLoads: whatever kinds an invite carries (add's default is info,exec), the node.env join
// writes from it loads; an install of an earlier build keeps starting.
func TestTheEnvFileJoinWritesLoads(t *testing.T) {
	r := newRig(t)
	for _, kinds := range [][]string{{"info", "exec"}, {"info"}, {"exec", "info", "echo", "sleep"}} {
		setJoinedEnv(t, r, kinds)
		cfg, err := loadConfig()
		if err != nil || !slices.Equal(cfg.kindList(), slices.Sorted(slices.Values(kinds))) {
			t.Fatalf("ALLOWED_KINDS=%s: kinds %v, err %v", strings.Join(kinds, ","), cfg.kindList(), err)
		}
	}
}

// TestAnUnknownAllowedKindStopsTheNode: a typo in ALLOWED_KINDS stops the node at start with an error that names the
// value and the kinds a node knows, instead of a node that refuses that kind forever.
func TestAnUnknownAllowedKindStopsTheNode(t *testing.T) {
	r := newRig(t)
	setJoinedEnv(t, r, []string{"info", "exec"})
	for text, bad := range map[string]string{"info,exce": `"exce"`, "info,Exec": `"Exec"`, "shell": `"shell"`, ",": "no kind"} {
		t.Setenv("ALLOWED_KINDS", text)
		_, err := loadConfig()
		if err == nil || !strings.Contains(err.Error(), "ALLOWED_KINDS") || !strings.Contains(err.Error(), bad) ||
			!strings.Contains(err.Error(), "echo,exec,info,sleep") {
			t.Fatalf("ALLOWED_KINDS=%s: err %v, want one naming %s and the kinds echo,exec,info,sleep", text, err, bad)
		}
	}
}

// TestAllowedKindsKeepsItsWhitespaceAndEmptyHandling: spaces around the list and its items are dropped; an empty or
// blank value is a missing variable.
func TestAllowedKindsKeepsItsWhitespaceAndEmptyHandling(t *testing.T) {
	r := newRig(t)
	setJoinedEnv(t, r, []string{"info", "exec"})
	t.Setenv("ALLOWED_KINDS", "  info , exec ")
	if cfg, err := loadConfig(); err != nil || !slices.Equal(cfg.kindList(), []string{"exec", "info"}) {
		t.Fatalf("spaces: kinds %v, err %v", cfg.kindList(), err)
	}
	for _, blank := range []string{"", "  "} {
		t.Setenv("ALLOWED_KINDS", blank)
		if _, err := loadConfig(); err == nil || err.Error() != "missing environment variables: ALLOWED_KINDS" {
			t.Fatalf("ALLOWED_KINDS=%q: err %v", blank, err)
		}
	}
}
