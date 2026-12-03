package node

import (
	"testing"
	"time"
)

func TestTheClockTrustsTheTakeWithTheShortestRoundTripOfTheLastHour(t *testing.T) {
	var c hubClock
	before := time.Now()
	if got := c.now(); got.Before(before) || got.After(time.Now()) {
		t.Fatalf("before any take the clock reads %v, not the local time", got)
	}
	now := time.Now()
	hub := unixSeconds(now) + 100 // the hub is 100 s ahead
	// Two hours ago, a round trip of 2 ms that said the hub was 500 s ahead: too old to count.
	c.observe(now.Add(-2*time.Hour), now.Add(-2*time.Hour+2*time.Millisecond), unixSeconds(now)-7200+500)
	// A round trip of 4 s whose reply came back late: its middle is off by up to 2 s.
	c.observe(now.Add(-10*time.Second), now.Add(-6*time.Second), hub-10+2)
	// A round trip of 20 ms.
	c.observe(now.Add(-time.Second), now.Add(-time.Second+20*time.Millisecond), hub-1+0.01)
	// The newest, a round trip of 1 s.
	c.observe(now.Add(-2*time.Second), now.Add(-time.Second), hub-1.5+0.7)

	offset := unixSeconds(c.now()) - unixSeconds(time.Now())
	if offset < 99.9 || offset > 100.1 {
		t.Fatalf("the offset is %.3f s; want 100 s from the take of 20 ms", offset)
	}
}

func TestTheNewestTakeCountsWhenNoneIsFromTheLastHour(t *testing.T) {
	var c hubClock
	now := time.Now()
	c.observe(now.Add(-3*time.Hour), now.Add(-3*time.Hour+time.Millisecond), unixSeconds(now)-3*3600+30)
	if offset := unixSeconds(c.now()) - unixSeconds(time.Now()); offset < 29.9 || offset > 30.1 {
		t.Fatalf("the offset is %.3f s; want 30 s", offset)
	}
}

func TestTheClockNeverReadsBeforeTheLatestTimeATakeReported(t *testing.T) {
	var c hubClock
	now := time.Now()
	if !c.observe(now, now.Add(time.Second), unixSeconds(now)+3600) {
		t.Fatal("the first take's time is not the latest")
	}
	// A later take with a shorter round trip says the hub is an hour behind what it said before.
	if c.observe(now.Add(time.Second), now.Add(time.Second+time.Millisecond), unixSeconds(now)) {
		t.Fatal("an earlier time counts as the latest")
	}
	if got := c.now(); got.Before(now.Add(time.Hour - time.Millisecond)) { // the float of Unix seconds drops nanoseconds
		t.Fatalf("the clock reads %v, before the latest time a take reported", got)
	}
}

// The take was an hour ago by the hub's and the wall clock, and the machine slept since: the monotonic clock stopped.
func TestASleepDropsTheClockSamples(t *testing.T) {
	var c hubClock
	now := time.Now()
	c.observe(now, now, unixSeconds(now)-3600)
	c.samples[0].wall = c.samples[0].wall.Add(-time.Hour)
	if offset := c.now().Sub(time.Now()); offset < -time.Second {
		t.Fatalf("the clock is %v behind: it counts the hour slept by the monotonic clock", -offset)
	}
}
