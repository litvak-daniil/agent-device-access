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
	// upLongEnough: only a connection that stayed up this long resets the backoff, so a relay that closes right
	// after EOSE is not dialled again every second.
	upLongEnough     = 30 * time.Second
	rateLimitedPause = 10 * time.Second
	bannedPause      = 5 * time.Minute
)

// relayState is one relay of NOSTR_RELAYS: its connection while subscribed, a pause after it refused events, and
// whether it is still sending an earlier answer.
type relayState struct {
	conn        *nostr.Conn
	pausedUntil time.Time
	why         string
	busy        bool
}

// relayPool keeps the node's subscription for order events on every relay of NOSTR_RELAYS and publishes answers to
// them (CONTRACT.md, "Channel" 7). Every event a relay delivers goes to onEvent; notify is called when a relay connects
// or finishes sending, so that an answer that waits for a relay is tried again.
type relayPool struct {
	urls     []string
	ownNostr string
	observe  func(relay, date string) // a clock sample from the Date header of a relay's websocket upgrade (E18)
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

// noticeLog logs a relay's NOTICE texts, which anyone running a relay can send as often and as long as it likes
// (up to a frame of nostr.MaxFrameBytes): per relay the first at once and then at most one a minute, cut to
// noticeLogChars, with the count of those left out.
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

// up: at least one relay holds the node's subscription.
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

// relaysUp says for every relay whether it holds the node's subscription now.
func (p *relayPool) relaysUp() map[string]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	states := map[string]bool{}
	for url, state := range p.relays {
		states[url] = state.conn != nil
	}
	return states
}

// relayLoop keeps the subscription on one relay: connect, subscribe, read until the connection ends, back off
// 1 s doubling to 60 s (with jitter) after every failure and after a connection that ended within upLongEnough.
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

// publishEverywhere sends the events to every connected relay that is not paused or still sending an earlier answer,
// each relay on its own. The answer is delivered as soon as one relay took every event: the node goes on to the next
// answer and the other relays finish in the background, so a relay that takes events and never answers OK holds one
// answer at a time and slows none (CONTRACT.md E25). A relay that answers "rate-limited" or "banned" is paused.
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
	results := make(chan published, len(targets)) // buffered: a relay that finishes after the answer was delivered does not block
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

// pauseIfAsked: NIP-01 machine-readable prefixes "rate-limited:" and a ban the relay names (relay.damus.io answered
// "banned: too many rate-limit violations" in the probe of 2026-11-20).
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
