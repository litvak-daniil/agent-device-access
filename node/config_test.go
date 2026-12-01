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

// TestDirectAddrIsValidatedAndCheckReadsIt: a DIRECT_ADDR that is not host:port stops the node at start, and check
// looks at the port node.env names, not at the one join writes.
func TestDirectAddrIsValidatedAndCheckReadsIt(t *testing.T) {
	r := newRig(t)
	setJoinedEnv(t, r, []string{"info"})
	for _, bad := range []string{"7701", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:http", ":7701"} {
		t.Setenv("DIRECT_ADDR", bad)
		if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "DIRECT_ADDR") {
			t.Errorf("DIRECT_ADDR=%q: err %v", bad, err)
		}
	}
	t.Setenv("DIRECT_ADDR", "127.0.0.1:9001")
	if cfg, err := loadConfig(); err != nil || cfg.DirectAddr != "127.0.0.1:9001" {
		t.Fatalf("a good DIRECT_ADDR: %+v %v", cfg.DirectAddr, err)
	}
	if addr, err := directOf(map[string]string{"DIRECT_ADDR": "127.0.0.1:9001"}); err != nil || addr != "127.0.0.1:9001" {
		t.Fatalf("check reads %q (%v)", addr, err)
	}
	if addr, err := directOf(map[string]string{"DIRECT_ADDR": "nope"}); err == nil || addr != installDirect {
		t.Fatalf("an invalid value: %q (%v)", addr, err)
	}
}
