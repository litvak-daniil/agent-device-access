// Package clock corrects the time from the Date headers of gateways and relays: a 443-only firewall drops NTP.
// It moves only when most of the sources heard from, and at least two, agree within Agreement.
package clock

import (
	"log"
	"maps"
	"math"
	"net/http"
	"slices"
	"sync"
	"time"
)

const (
	SamplesPerSource = 5
	// SampleLifetime keeps a relay's sample from a days-old connection from outvoting the gateways' fresh ones.
	SampleLifetime = time.Hour
	Agreement      = 5 * time.Second
	WarnBeyond     = 30 * time.Second
	logEvery       = time.Hour
	// dateResolution: a Date header is cut to whole seconds, so the true server time is on average half a second later.
	dateResolution = 500 * time.Millisecond
)

type sample struct {
	offset time.Duration
	at     time.Duration
}

type Clock struct {
	Local     func() time.Time
	Monotonic func() time.Duration

	mu           sync.Mutex
	started      bool
	startWall    time.Time
	startMono    time.Duration
	sources      map[string][]sample
	offset       time.Duration
	settled      bool
	settledCh    chan struct{}
	warned       bool
	beyondLog    time.Duration
	disagreed    bool
	disagreedLog time.Duration
}

func New() *Clock {
	start := time.Now()
	return &Clock{Local: time.Now, Monotonic: func() time.Duration { return time.Since(start) }}
}

func (c *Clock) init() {
	if c.sources == nil {
		c.sources = map[string][]sample{}
		c.settledCh = make(chan struct{})
	}
}

// wall strips the monotonic reading: Sub of two times that carry one would hide a step of the wall clock.
func (c *Clock) wall() time.Time { return c.Local().Round(0) }

func (c *Clock) steady(mono time.Duration) time.Time {
	return c.startWall.Add(mono - c.startMono)
}

func (c *Clock) Observe(source, date string) {
	server, err := http.ParseTime(date)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	at := c.Monotonic()
	if !c.started {
		c.startWall, c.startMono, c.started = c.wall(), at, true
	}
	samples := append(c.sources[source], sample{offset: server.Add(dateResolution).Sub(c.steady(at)), at: at})
	if len(samples) > SamplesPerSource {
		samples = samples[len(samples)-SamplesPerSource:]
	}
	c.sources[source] = samples
	c.update(at)
}

func (c *Clock) update(at time.Duration) {
	for name, samples := range c.sources {
		fresh := slices.DeleteFunc(samples, func(s sample) bool { return at-s.at > SampleLifetime })
		if len(fresh) == 0 {
			delete(c.sources, name)
			continue
		}
		c.sources[name] = fresh
	}
	names := slices.Sorted(maps.Keys(c.sources))
	perSource := make([]time.Duration, len(names))
	for i, name := range names {
		offsets := make([]time.Duration, len(c.sources[name]))
		for j, s := range c.sources[name] {
			offsets[j] = s.offset
		}
		perSource[i] = median(offsets)
	}
	group := largestAgreeingGroup(perSource)
	if len(group) < 2 || 2*len(group) <= len(perSource) {
		if len(perSource) >= 2 && (!c.disagreed || at-c.disagreedLog >= logEvery) {
			log.Printf("clock: the time sources do not agree (%s); the corrected time stays %v from the local clock",
				c.offsetsText(names, perSource, at), c.ahead(at).Round(time.Second))
			c.disagreed, c.disagreedLog = true, at
		}
		return
	}
	c.offset = median(group)
	if !c.settled {
		c.settled = true
		close(c.settledCh)
	}
	ahead := c.ahead(at)
	beyond := time.Duration(math.Abs(float64(ahead))) > WarnBeyond
	switch {
	case beyond && (!c.warned || at-c.beyondLog >= logEvery):
		log.Printf("clock: local time minus the sources' Date headers is %v (%d of %d sources agree); orders, passes and board timestamps use the corrected time",
			(-ahead).Round(time.Second), len(group), len(perSource))
		c.warned, c.beyondLog = true, at
	case !beyond && c.warned:
		log.Printf("clock: the local clock is within %v of the sources' Date headers again", WarnBeyond)
		c.warned = false
	}
}

func (c *Clock) ahead(at time.Duration) time.Duration {
	if !c.settled {
		return 0
	}
	return c.steady(at).Add(c.offset).Sub(c.wall())
}

func largestAgreeingGroup(values []time.Duration) []time.Duration {
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	var best []time.Duration
	for start := range sorted {
		end := start
		// As uint64: the values are sorted, so the difference is at least 0 and fits even where a Duration overflows.
		for end < len(sorted) && uint64(sorted[end]-sorted[start]) <= uint64(Agreement) {
			end++
		}
		if end-start > len(best) {
			best = sorted[start:end]
		}
	}
	return best
}

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.settled {
		return c.Local()
	}
	return c.steady(c.Monotonic()).Add(c.offset)
}

func (c *Clock) Settled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settled
}

func (c *Clock) WaitSettled() {
	c.mu.Lock()
	c.init()
	ch := c.settledCh
	c.mu.Unlock()
	<-ch
}

func median(values []time.Duration) time.Duration {
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	middle := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[middle]
	}
	// Halves first: the sum of two offsets beyond 146 years (a Date header far from now) overflows a Duration.
	a, b := sorted[middle-1], sorted[middle]
	return a/2 + b/2 + (a%2+b%2)/2
}

func (c *Clock) offsetsText(names []string, offsets []time.Duration, at time.Duration) string {
	toLocal := c.steady(at).Sub(c.wall())
	text := ""
	for i, name := range names {
		if i > 0 {
			text += ", "
		}
		text += name + " " + (offsets[i] + toLocal).Round(time.Second).String()
	}
	return text
}
