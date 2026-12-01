package node

import (
	"context"
	"fmt"
	"log"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/litvak-daniil/agent-device-access/nostr"
)

const (
	dialTimeout      = 15 * time.Second
	subscribeTimeout = 15 * time.Second
	publishTimeout   = 15 * time.Second
	reconnectStart   = time.Second
	reconnectMax     = time.Minute
	// A relay that closes right after EOSE must not reset the backoff and be dialled every second.
	upLongEnough     = 30 * time.Second
	rateLimitedPause = 10 * time.Second
	bannedPause      = 5 * time.Minute
)

type relayState struct {
	conn        *nostr.Conn
	pausedUntil time.Time
	why         string
	busy        bool
}

type relayPool struct {
	urls     []string
	ownNostr string
	observe  func(relay, date string) // a clock sample from the Date header of the websocket upgrade
	onEvent  func(relay string, e nostr.Event)
	notify   func()

	notices noticeLog

	mu     sync.Mutex
	relays map[string]*relayState
}

const (
	noticeEvery    = time.Minute
	noticeLogChars = 200
)

// Anyone running a relay can send NOTICEs as often as it likes, so they are logged at most once a minute per relay.
type noticeLog struct {
	mu   sync.Mutex
	last map[string]time.Time
	left map[string]int
	now  func() time.Time // time.Now when nil
}

func (n *noticeLog) notice(relay, text string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now
	if n.now != nil {
		now = n.now
	}
	if n.last == nil {
		n.last, n.left = map[string]time.Time{}, map[string]int{}
	}
	if last, logged := n.last[relay]; logged && now().Sub(last) < noticeEvery {
		n.left[relay]++
		return
	}
	if runes := []rune(text); len(runes) > noticeLogChars {
		text = string(runes[:noticeLogChars]) + fmt.Sprintf("... (%d characters)", len(runes))
	}
	log.Printf("channel %s: NOTICE %q (%d more within the last %v left out)", relay, text, n.left[relay], noticeEvery)
	n.last[relay], n.left[relay] = now(), 0
}

func newRelayPool(urls []string, ownNostr string, observe func(relay, date string), onEvent func(relay string, e nostr.Event), notify func()) *relayPool {
	relays := map[string]*relayState{}
	for _, url := range urls {
		relays[url] = &relayState{}
	}
	return &relayPool{urls: urls, ownNostr: ownNostr, observe: observe, onEvent: onEvent, notify: notify, relays: relays}
}

func (p *relayPool) start() {
	for _, url := range p.urls {
		go p.relayLoop(url)
	}
}

func (p *relayPool) up() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, state := range p.relays {
		if state.conn != nil {
			return true
		}
	}
	return false
}

func (p *relayPool) relaysUp() map[string]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	states := map[string]bool{}
	for url, state := range p.relays {
		states[url] = state.conn != nil
	}
	return states
}

func (p *relayPool) relayLoop(url string) {
	backoff := reconnectStart
	outage := outageLog{what: "channel " + url}
	for {
		conn, err := p.connect(url)
		if err != nil {
			outage.failed(err, time.Now())
			time.Sleep(jittered(backoff))
			backoff = min(2*backoff, reconnectMax)
			continue
		}
		outage.succeeded(time.Now())
		p.setConn(url, conn)
		upSince := time.Now()
		<-conn.Done()
		p.setConn(url, nil)
		outage.failed(fmt.Errorf("the connection ended: %v", conn.Err()), time.Now())
		if time.Since(upSince) >= upLongEnough {
			backoff = reconnectStart
		}
		time.Sleep(jittered(backoff))
		backoff = min(2*backoff, reconnectMax)
	}
}

func (p *relayPool) connect(url string) (*nostr.Conn, error) {
	handlers := nostr.Handlers{
		Event:  func(_ string, e nostr.Event) { p.onEvent(url, e) },
		Notice: func(text string) { p.notices.notice(url, text) },
		Closed: func(conn *nostr.Conn, sub, reason string) {
			log.Printf("channel %s: the relay closed subscription %q: %q; reconnecting", url, sub, reason)
			conn.Close()
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	conn, err := nostr.Dial(ctx, url, handlers, func(date string) { p.observe(url, date) })
	if err != nil {
		return nil, err
	}
	subscribeCtx, cancelSubscribe := context.WithTimeout(context.Background(), subscribeTimeout)
	defer cancelSubscribe()
	if err := conn.Subscribe(subscribeCtx, "orders", nostr.Filter(nostr.OrderKind, p.ownNostr)); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (p *relayPool) setConn(url string, conn *nostr.Conn) {
	p.mu.Lock()
	p.relays[url].conn = conn
	p.mu.Unlock()
	if conn != nil {
		p.notify()
	}
}

// Delivered once one relay took every event, so a relay that never answers OK holds one answer at a time.
func (p *relayPool) publishEverywhere(events []nostr.Event) (bool, string) {
	p.mu.Lock()
	targets := map[string]*nostr.Conn{}
	var skipped []string
	now := time.Now()
	for url, state := range p.relays {
		switch {
		case state.conn == nil:
			skipped = append(skipped, url+": not connected")
		case now.Before(state.pausedUntil):
			skipped = append(skipped, fmt.Sprintf("%s: paused for %v after %q", url, state.pausedUntil.Sub(now).Round(time.Second), state.why))
		case state.busy:
			skipped = append(skipped, url+": still sending an earlier answer")
		default:
			targets[url] = state.conn
			state.busy = true
		}
	}
	p.mu.Unlock()

	type published struct {
		url    string
		took   bool
		report string
	}
	results := make(chan published, len(targets)) // buffered: a relay that finishes after delivery does not block
	for url, conn := range targets {
		go func() {
			took, report := p.publishTo(url, conn, events)
			p.mu.Lock()
			p.relays[url].busy = false
			p.mu.Unlock()
			results <- published{url, took, report}
			p.notify() // an answer that waited for a busy relay is tried again
		}()
	}
	reports := skipped
	for sending := len(targets); sending > 0; sending-- {
		result := <-results
		reports = append(reports, result.url+": "+result.report)
		if result.took {
			if sending > 1 {
				reports = append(reports, fmt.Sprintf("%d more still sending", sending-1))
			}
			return true, strings.Join(reports, "; ")
		}
	}
	return false, strings.Join(reports, "; ")
}

func (p *relayPool) publishTo(url string, conn *nostr.Conn, events []nostr.Event) (bool, string) {
	for i, e := range events {
		ctx, cancel := context.WithTimeout(context.Background(), publishTimeout)
		ok, err := conn.Publish(ctx, e)
		cancel()
		if err != nil {
			return false, fmt.Sprintf("event %d of %d: %v", i+1, len(events), err)
		}
		if !ok.Accepted {
			p.pauseIfAsked(url, ok.Message)
			return false, fmt.Sprintf("event %d of %d refused: %q", i+1, len(events), ok.Message)
		}
	}
	return true, "taken"
}

// NIP-01's "rate-limited:" prefix, or a ban the relay names.
func (p *relayPool) pauseIfAsked(url, message string) {
	var pause time.Duration
	switch {
	case strings.HasPrefix(message, "rate-limited"):
		pause = rateLimitedPause
	case strings.HasPrefix(message, "banned"):
		pause = bannedPause
	default:
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.relays[url].pausedUntil, p.relays[url].why = time.Now().Add(pause), message
}

func jittered(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64()))
}
