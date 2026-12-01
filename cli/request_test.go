package cli

import (
	"strings"
	"testing"
)

// An agent name the issuer would refuse (supabase/functions/issuer/lib.ts AGENT_PATTERN) is refused here, before a
// key is made or the issuer is called: the store and the issuer are nil, so any use of them would panic.
func TestRequestRefusesAnAgentNameTheIssuerRefuses(t *testing.T) {
	for _, agent := range []string{"claude_cloud", strings.Repeat("a", 24), "a.b"} {
		err := request(nil, nil, []string{"jetson"}, []string{"info"}, 1, agent, nil)
		if err == nil || !strings.Contains(err.Error(), "not an agent name") {
			t.Errorf("agent %q: got %v, want the agent name refused", agent, err)
		}
	}
}
