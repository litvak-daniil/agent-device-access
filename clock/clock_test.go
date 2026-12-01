package clock

import (
	"bytes"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func captureLog(t *testing.T) *bytes.Buffer {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &logged
}

// Offset is the corrected time minus the local clock, 0 before the sources first agree.
func (c *Clock) Offset() time.Duration {
	return c.Now().Sub(c.Local())
}

// observe gives each source one sample: its Date header at local plus skew.
func observe(c *Clock, local time.Time, skews map[string]time.Duration) {
	for source, skew := range skews {
		c.Observe(source, local.Add(skew).Format(http.TimeFormat))
	}
}

// stoppedClock is a device whose wall and monotonic clocks stand still at local.
func stoppedClock(local time.Time) *Clock {
	return &Clock{Local: func() time.Time { return local }, Monotonic: func() time.Duration { return 0 }}
}

func TestTheSourcesThatAgreeCorrectTheClockAndALargeOffsetIsLogged(t *testing.T) {
	logged := captureLog(t)
	local := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := stoppedClock(local)
	if c.Now() != local || c.Settled() {
		t.Fatal("without a sample the clock is not the local one")
	}
	observe(c, local, map[string]time.Duration{"g1": 2 * time.Hour, "g2": 2*time.Hour + time.Second, "r1": 2 * time.Hour, "r2": 400 * time.Hour})
	c.Observe("g1", "not a date")
	if offset := c.Offset(); offset < 2*time.Hour || offset > 2*time.Hour+2*time.Second || !c.Settled() {
		t.Fatalf("offset %v settled %v, want about 2 h", offset, c.Settled())
	}
	if got := strings.Count(logged.String(), "local time minus the sources' Date headers is"); got != 1 {
		t.Fatalf("logged the offset %d times:\n%s", got, logged.String())
	}
	for range SamplesPerSource {
		observe(c, local, map[string]time.Duration{"g1": 0, "g2": 0, "r1": 0})
	}
	if offset := c.Offset(); offset != dateResolution {
		t.Fatalf("offset %v after the sources agree on the local time", offset)
	}
	if !strings.Contains(logged.String(), "within 30s of the sources' Date headers again") {
		t.Fatalf("the return was not logged:\n%s", logged.String())
	}
}

// TestOneLyingSourceOfTwoMovesNothing: two gateways that disagree give no majority, so the clock stays where it was and
// the disagreement is logged; a third source that agrees with one of them settles it.
func TestOneLyingSourceOfTwoMovesNothing(t *testing.T) {
	logged := captureLog(t)
	local := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := stoppedClock(local)
	for range SamplesPerSource {
		observe(c, local, map[string]time.Duration{"honest": 0, "liar": 700 * time.Second})
	}
	if c.Offset() != 0 || c.Settled() {
		t.Fatalf("offset %v settled %v with one liar of two", c.Offset(), c.Settled())
	}
	if !strings.Contains(logged.String(), "the time sources do not agree") {
		t.Fatalf("the disagreement was not logged:\n%s", logged.String())
	}
	observe(c, local, map[string]time.Duration{"relay": 0})
	if c.Offset() != dateResolution || !c.Settled() {
		t.Fatalf("offset %v settled %v with two of three agreeing", c.Offset(), c.Settled())
	}
	for range 2 * SamplesPerSource {
		observe(c, local, map[string]time.Duration{"liar": 700 * time.Second})
	}
	if c.Offset() != dateResolution {
		t.Fatalf("many samples of one liar moved the clock to %v", c.Offset())
	}
	done := make(chan struct{})
	go func() { c.WaitSettled(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("WaitSettled did not return on a settled clock")
	}
}
