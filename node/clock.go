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
}

// mid carries Go's monotonic reading, so a step of the local wall clock does not move the corrected time.
type clockSample struct {
	mid time.Time     // halfway between sending the take and receiving its reply
	rtt time.Duration // the round trip
	hub time.Time     // the hub's time in the reply
}

const clockSamplesFor = time.Hour

func (c *hubClock) observe(sent, received time.Time, hubNow float64) {
	rtt := received.Sub(sent)
	sample := clockSample{mid: sent.Add(rtt / 2), rtt: rtt, hub: time.Unix(0, int64(hubNow*1e9))}
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := []clockSample{sample}
	for _, old := range c.samples {
		if received.Sub(old.mid) <= clockSamplesFor {
			kept = append(kept, old)
		}
	}
	c.samples = kept
}

// now is the corrected time. Before the first take it is the local clock's; every order is checked after a take.
func (c *hubClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.samples) == 0 {
		return time.Now()
	}
	best := c.samples[0] // the newest, kept even when it is older than an hour
	for _, s := range c.samples[1:] {
		if s.rtt < best.rtt && time.Since(s.mid) <= clockSamplesFor {
			best = s
		}
	}
	return best.hub.Add(time.Since(best.mid))
}

func unixSeconds(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }
