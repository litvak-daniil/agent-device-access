// Package clock corrects the node's time with the Date headers of the HTTPS answers of its gateways and relays: under
// a firewall that passes only TCP 443, NTP is dropped, and a board without a real-time clock starts with a stale time.
//
// Each source (a gateway or a relay URL) is trusted for nothing on its own: the corrected time moves only when most of
// the sources heard from, and at least two, agree within Agreement. Samples are placed on the monotonic clock, so a
// step of the local wall clock after them (NTP after boot, date -s) moves nothing, and a sample older than
// SampleLifetime no longer counts.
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
	// SamplesPerSource is how many recent samples of one source its median is taken over.
	SamplesPerSource = 5
	// SampleLifetime: a sample older than this, on the monotonic clock, no longer counts. A relay gives one sample per
	// connection and a connection may live for days while the device's crystal drifts; its old sample must not
	// outvote the gateways', which come every OWNER_RECORD_EVERY_S.
	SampleLifetime = time.Hour
	// Agreement: two sources agree when their offsets differ by at most this.
	Agreement = 5 * time.Second
	// WarnBeyond: a corrected time further than this from the local clock is logged.
	WarnBeyond = 30 * time.Second
	logEvery   = time.Hour
	// dateResolution: a Date header is cut to whole seconds, so the true server time is on average half a second later.
	dateResolution = 500 * time.Millisecond
)

// sample is one Date header of a source: the source's time minus the steady clock, and when the answer came, on the
// monotonic clock.
type sample struct {
	offset time.Duration
	at     time.Duration
}

// Clock is the corrected time: the local clock until the time sources first agree, then the time they agreed on,
// carried forward on the monotonic clock.
type Clock struct {
	// Local is the device's wall clock: the corrected time until the sources first agree, and what the logs compare
	// the corrected time with.
	Local func() time.Time
	// Monotonic counts up from a fixed instant (Go's monotonic reading, New): a step of the wall clock does not move
	// it. Tests set both.
	Monotonic func() time.Duration

	mu           sync.Mutex
	started      bool
	startWall    time.Time     // Local() at the first sample
	startMono    time.Duration // Monotonic() at the first sample
	sources      map[string][]sample
	offset       time.Duration // the agreed sources' time minus the steady clock
	settled      bool
	settledCh    chan struct{}
	warned       bool
	beyondLog    time.Duration // monotonic
	disagreed    bool
	disagreedLog time.Duration // monotonic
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

// wall is Local() as a wall-clock reading only. time.Now() carries a monotonic reading too, and Sub of two times that
// both carry one subtracts the monotonic readings, so a step of the wall clock would stay invisible in every
// comparison with the local clock.
func (c *Clock) wall() time.Time { return c.Local().Round(0) }

// steady is the local clock of the first sample carried forward on the monotonic clock: it moves with the time that
// passes and never with a step of the wall clock.
func (c *Clock) steady(mono time.Duration) time.Time {
	return c.startWall.Add(mono - c.startMono)
}

// Observe takes one Date header of a source, at the moment its answer arrived. An empty or unparsable header is
// skipped.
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

// update forgets samples older than SampleLifetime, then applies the median of the largest group of sources that
// agree, when that group holds most of the sources heard from and at least two; otherwise it keeps the offset it had
// and logs, at most once an hour, that the sources disagree.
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

// ahead is the corrected time minus the local clock at the monotonic reading at; 0 before the sources first agree.
func (c *Clock) ahead(at time.Duration) time.Duration {
	if !c.settled {
		return 0
	}
	return c.steady(at).Add(c.offset).Sub(c.wall())
}

// largestAgreeingGroup is the largest set of values that all lie within Agreement of one of them (the first such set
// in sorted order when two are as large).
func largestAgreeingGroup(values []time.Duration) []time.Duration {
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	var best []time.Duration
	for start := range sorted {
		end := start
		for end < len(sorted) && sorted[end]-sorted[start] <= Agreement {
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

// Settled reports whether the sources have agreed at least once.
func (c *Clock) Settled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settled
}

// WaitSettled blocks until the sources have agreed once.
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
	return (sorted[middle-1] + sorted[middle]) / 2
}

// offsetsText names each source with its Date header minus the local clock now.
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
