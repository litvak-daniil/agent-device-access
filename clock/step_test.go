package clock

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// deviceClock is a device's two clocks under the test's control: the wall clock, which NTP or date -s may step, and
// the monotonic one, which only counts up.
type deviceClock struct {
	wall      time.Time
	monotonic time.Duration
}

func (d *deviceClock) clock() *Clock {
	return &Clock{Local: func() time.Time { return d.wall }, Monotonic: func() time.Duration { return d.monotonic }}
}

// pass lets the time go by on both clocks.
func (d *deviceClock) pass(elapsed time.Duration) {
	d.wall, d.monotonic = d.wall.Add(elapsed), d.monotonic+elapsed
}

func dateOf(at time.Time) string { return at.UTC().Format(http.TimeFormat) }

func near(corrected, truth time.Time) bool {
	off := corrected.Sub(truth)
	return off >= -time.Second && off <= time.Second
}

var fiveSources = []string{"wss://r1", "wss://r2", "wss://r3", "https://g1", "https://g2"}

// TestAStepOfTheLocalClockAfterTheSamplesMovesNothing (review finding 1): the three relays give a sample only at their
// websocket upgrade; the local clock is then stepped (NTP after boot, date -s) by three days, either way. The corrected
// time stays the sources' time, at once and through a day of gateway fetches every 5 minutes.
func TestAStepOfTheLocalClockAfterTheSamplesMovesNothing(t *testing.T) {
	for _, step := range []time.Duration{3 * 24 * time.Hour, -3 * 24 * time.Hour} {
		truth := time.Unix(1_800_000_000, 0)
		device := &deviceClock{wall: truth.Add(-step)}
		c := device.clock()
		for _, source := range fiveSources {
			c.Observe(source, dateOf(truth))
		}
		if !near(c.Now(), truth) {
			t.Fatalf("step %v: before the step the corrected time is off by %v", step, c.Now().Sub(truth))
		}
		device.wall = truth
		if !near(c.Now(), truth) {
			t.Fatalf("step %v: right after the step the corrected time is off by %v", step, c.Now().Sub(truth))
		}
		for range 24 * 12 {
			device.pass(5 * time.Minute)
			truth = truth.Add(5 * time.Minute)
			c.Observe("https://g1", dateOf(truth))
			c.Observe("https://g2", dateOf(truth))
			if !near(c.Now(), truth) {
				t.Fatalf("step %v: the corrected time is off by %v", step, c.Now().Sub(truth))
			}
		}
	}
}

// TestOldSamplesDoNotOutvoteFreshOnes (review finding 1): a relay gives one sample per connection, and a connection
// may live for days while the device's crystal drifts (no NTP behind a 443-only firewall). After SampleLifetime its
// sample no longer counts, so the gateways' fresh ones carry the clock.
func TestOldSamplesDoNotOutvoteFreshOnes(t *testing.T) {
	truth := time.Unix(1_800_000_000, 0)
	device := &deviceClock{wall: truth}
	c := device.clock()
	for _, source := range fiveSources {
		c.Observe(source, dateOf(truth))
	}
	for range 3 * 24 * 12 {
		device.pass(5*time.Minute - 5*time.Minute/10_000) // a crystal 100 ppm slow
		truth = truth.Add(5 * time.Minute)
		c.Observe("https://g1", dateOf(truth))
		c.Observe("https://g2", dateOf(truth))
	}
	if !near(c.Now(), truth) {
		t.Fatalf("after three days the corrected time is off by %v", c.Now().Sub(truth))
	}
	// One gateway alone is not enough: with the relays' samples gone, a liar among the two moves nothing.
	held := c.Now().Sub(truth)
	for range SamplesPerSource {
		device.pass(5 * time.Minute)
		truth = truth.Add(5 * time.Minute)
		c.Observe("https://g1", dateOf(truth))
		c.Observe("https://g2", dateOf(truth.Add(time.Hour)))
	}
	if moved := c.Now().Sub(truth) - held; moved < -time.Second || moved > time.Second {
		t.Fatalf("one lying gateway of two moved the corrected time by %v", moved)
	}
}

// TestTheLocalClockIsComparedByItsWallReading: time.Now() carries a monotonic reading, and Sub of two such times
// ignores a step of the wall clock between them, so the 30 s warning would never log after one. The clock keeps and
// compares the wall reading only.
func TestTheLocalClockIsComparedByItsWallReading(t *testing.T) {
	c := &Clock{Local: time.Now, Monotonic: func() time.Duration { return 0 }}
	c.Observe("wss://r1", dateOf(time.Now()))
	if strings.Contains(c.startWall.String(), "m=") {
		t.Fatalf("the first sample's local time %s carries a monotonic reading", c.startWall)
	}
	if strings.Contains(c.wall().String(), "m=") {
		t.Fatalf("the local time %s carries a monotonic reading", c.wall())
	}
}
