package contract

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/internal/fakes"
)

// TestOneRelayThatNeverAnswersOKSlowsNothing (review finding 4): of the device's two relays, one forwards every event
// but never answers OK. One relay taking the events is enough, on the node's side and the sender's: orders sent one
// after another and four at once are each answered within seconds, not one per 15 s.
func TestOneRelayThatNeverAnswersOKSlowsNothing(t *testing.T) {
	s, node, snd := processStand(t)
	s.relays[1].Set(func(r *fakes.Relay) { r.Mode = fakes.Silent })
	node.start()
	if !node.up() {
		t.Fatal("the node never subscribed")
	}
	token := snd.token(tokenOptions{})
	for i := range 3 {
		text := fmt.Sprintf("in a row %d", i)
		started := time.Now()
		got := snd.send(snd.message(token, "echo", map[string]any{"text": text}), 30*time.Second)
		if took := time.Since(started); output(got) != text || took > 5*time.Second {
			t.Fatalf("order %d: %q (%v) after %v", i, output(got), got.err, took)
		}
	}
	var wg sync.WaitGroup
	outputs, took := make([]string, 4), make([]time.Duration, 4)
	started := time.Now()
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outputs[i] = output(snd.send(snd.message(token, "echo", map[string]any{"text": fmt.Sprintf("at once %d", i)}), 60*time.Second))
			took[i] = time.Since(started)
		}()
	}
	wg.Wait()
	for i := range 4 {
		if outputs[i] != fmt.Sprintf("at once %d", i) || took[i] > 8*time.Second {
			t.Fatalf("four at once: outputs %q after %v", outputs, took)
		}
	}
}
