package node

import (
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/litvak-daniil/agent-device-access/nostr"
)

const (
	// An answer no relay took is dropped after this; the sender's next copy of the order gets it again.
	pendingFor   = 10 * time.Minute
	pendingLimit = 256
	retryPending = 5 * time.Second
)

type pendingAnswer struct {
	orderID string
	events  []nostr.Event
	until   time.Time
}

// Answers live in memory only: the stored answer is the durable copy that the sender's next copy of the order gets.
type outbound struct {
	wake chan struct{}

	mu      sync.Mutex
	pending []pendingAnswer
}

func newOutbound() *outbound {
	return &outbound{wake: make(chan struct{}, 1)}
}

func (o *outbound) poke() {
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

func (o *outbound) add(item pendingAnswer) {
	o.mu.Lock()
	for _, waiting := range o.pending {
		if waiting.orderID == item.orderID {
			o.mu.Unlock()
			return
		}
	}
	o.pending = append(o.pending, item)
	if over := len(o.pending) - pendingLimit; over > 0 {
		for _, dropped := range o.pending[:over] {
			log.Printf("answer for %q dropped: %d answers wait for a relay; the sender's next copy of the order gets it again", dropped.orderID, pendingLimit)
		}
		o.pending = o.pending[over:]
	}
	o.mu.Unlock()
	o.poke()
}

func (o *outbound) head() (pendingAnswer, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.pending) == 0 {
		return pendingAnswer{}, false
	}
	return o.pending[0], true
}

func (o *outbound) pop() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.pending = o.pending[1:]
}

func (o *outbound) flushLoop(publish func(events []nostr.Event) (bool, string)) {
	outage := outageLog{what: "answer delivery"}
	for {
		item, ok := o.head()
		if !ok {
			<-o.wake
			continue
		}
		if time.Now().After(item.until) {
			log.Printf("answer for %q dropped: no relay took it for %v; the sender's next copy of the order gets it again", item.orderID, pendingFor)
			o.pop()
			continue
		}
		delivered, report := publish(item.events)
		if delivered {
			outage.succeeded(time.Now())
			log.Printf("answer for %q sent in %d events: %s", item.orderID, len(item.events), report)
			o.pop()
			continue
		}
		outage.failed(fmt.Errorf("answer for %q: %s", item.orderID, report), time.Now())
		select {
		case <-o.wake:
		case <-time.After(retryPending):
		}
	}
}
