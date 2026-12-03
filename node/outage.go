package node

import (
	"log"
	"sync"
	"time"
)

// A failure that goes on is logged when it starts, at most once a minute while it lasts, and when it ends.
const outageLogEvery = time.Minute

// The listener and the worker both sign in, so they share loginFailures.
type outageLog struct {
	what string

	mu       sync.Mutex
	down     bool
	since    time.Time
	failures int
	logged   time.Time
}

func (o *outageLog) failed(err error, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.failures++
	if !o.down {
		o.down, o.since, o.failures, o.logged = true, now, 1, now
		log.Printf("%s: down (%v); retrying", o.what, err)
		return
	}
	if now.Sub(o.logged) >= outageLogEvery {
		o.logged = now
		log.Printf("%s: still down, %d attempts in %v: %v", o.what, o.failures, now.Sub(o.since).Round(time.Second), err)
	}
}

func (o *outageLog) succeeded(now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.down {
		log.Printf("%s: up again after %d failed attempts in %v", o.what, o.failures, now.Sub(o.since).Round(time.Millisecond))
		o.down = false
	}
}
