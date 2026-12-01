package node

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// TestTheDirectPortRunsNoOrderBeforeTheClockSettles (review finding 7): at a boot with a stale clock and no two time
// sources agreeing yet, an order on the direct port would be checked against the local clock: a correct one refused
// "order too old" and remembered, or a pass that expired run. The port answers 503 until the sources agree, as the
// channel waits (E18).
func TestTheDirectPortRunsNoOrderBeforeTheClockSettles(t *testing.T) {
	r := newRig(t)
	stale := time.Unix(testNow, 0).Add(-time.Hour) // the local clock an hour behind
	clk := &clock.Clock{Local: func() time.Time { return stale }, Monotonic: func() time.Duration { return 0 }}
	r.node.clock = clk
	server := httptest.NewServer(directHandler(r.node, newLink(r.node)))
	defer server.Close()
	message := orderMessage(r.token(nil), r.order("early", nil))
	post := func() (int, wire.Answer) {
		body, _ := json.Marshal(message)
		resp, err := http.Post(server.URL+"/orders", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var reply struct {
			Answer string `json:"answer"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&reply)
		var answer wire.Answer
		_ = wire.Open(r.node.pub, reply.Answer, &answer)
		return resp.StatusCode, answer
	}
	if status, answer := post(); status != http.StatusServiceUnavailable || r.runsNow() != 0 || len(r.node.journalCopy()) != 0 {
		t.Fatalf("before the clock settled: %d %+v, runs %d, journal %d", status, answer, r.runsNow(), len(r.node.journalCopy()))
	}
	for _, source := range []string{"g1", "g2"} {
		clk.Observe(source, time.Unix(testNow, 0).UTC().Format(http.TimeFormat))
	}
	if status, answer := post(); status != http.StatusOK || answer.Decision != "accepted" || r.runsNow() != 1 {
		t.Fatalf("once the sources agree: %d %+v, runs %d", status, answer, r.runsNow())
	}
}
