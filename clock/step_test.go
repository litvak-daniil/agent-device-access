package clock

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

type deviceClock struct {
	wall      time.Time
	monotonic time.Duration
}

func (d *deviceClock) clock() *Clock {
	return &Clock{Local: func() time.Time { return d.wall }, Monotonic: func() time.Duration { return d.monotonic }}
}

func (d *deviceClock) pass(elapsed time.Duration) {
	d.wall, d.monotonic = d.wall.Add(elapsed), d.monotonic+elapsed
}

func dateOf(at time.Time) string { return at.UTC().Format(http.TimeFormat) }

func near(corrected, truth time.Time) bool {
	off := corrected.Sub(truth)
	return off >= -time.Second && off <= time.Second
}

var fiveSources = []string{"wss://r1", "wss://r2", "wss://r3", "https://g1", "https://g2"}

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
