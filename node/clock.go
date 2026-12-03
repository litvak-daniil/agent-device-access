package node

import (
	"sync"
	"time"
)

// hubClock is the hub's time as node_take reports it. Of the takes in the last hour it trusts the one with the
// shortest round trip: its error is at most half that round trip.
type hubClock struct {
	mu      sync.Mutex
	samples []clockSample
	latest  time.Time // the latest time a take reported, kept across restarts: now never reads earlier
}

// mid carries Go's monotonic reading, so a step of the local wall clock does not move the corrected time.
type clockSample struct {
	mid  time.Time     // halfway between sending the take and receiving its reply
	wall time.Time     // mid without the monotonic reading
	rtt  time.Duration // the round trip
	hub  time.Time     // the hub's time in the reply
}

const (
	clockSamplesFor = time.Hour
	// The monotonic clock stops while the machine sleeps (darwin, linux); the wall clock this far ahead of it means a
	// sleep, after which no sample gives the hub's time.
	clockSleptAfter = 10 * time.Second
)

// observe returns whether the take's time is the latest yet.
func (c *hubClock) observe(sent, received time.Time, hubNow float64) bool {
	rtt := received.Sub(sent)
	mid := sent.Add(rtt / 2)
	sample := clockSample{mid: mid, wall: mid.Round(0), rtt: rtt, hub: time.Unix(0, int64(hubNow*1e9))}
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := []clockSample{sample}
	for _, old := range c.samples {
		if received.Sub(old.mid) <= clockSamplesFor {
			kept = append(kept, old)
		}
	}
	c.samples = kept
	if !sample.hub.After(c.latest) {
		return false
	}
	c.latest = sample.hub
	return true
}

func (c *hubClock) latestTime() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.latest
}

// now is the corrected time. Before the first take it is the local clock's; every order is checked after a take.
func (c *hubClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.samples) > 0 && time.Since(c.samples[0].wall)-time.Since(c.samples[0].mid) > clockSleptAfter {
		c.samples = nil
	}
	now := time.Now()
	if len(c.samples) > 0 {
		best := c.samples[0] // the newest, kept even when it is older than an hour
		for _, s := range c.samples[1:] {
			if s.rtt < best.rtt && time.Since(s.mid) <= clockSamplesFor {
				best = s
			}
		}
		now = best.hub.Add(time.Since(best.mid))
	}
	if now.Before(c.latest) {
		return c.latest
	}
	return now
}

func unixSeconds(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }
