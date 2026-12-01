package nostr

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// MaxFrameBytes caps what the node reads of one relay message; an answer chunk event is about 55 KB.
const MaxFrameBytes = 1 << 20

// PingEvery and PingTimeout: every connection sends a websocket ping this often and is closed when no pong comes in
// time. A connection that died without a close (the route changed when the uplink moved from a phone to a cable, or
// the device was suspended) ends within PingEvery + PingTimeout, not when TCP keepalive gives up minutes later.
const (
	PingEvery   = 30 * time.Second
	PingTimeout = 10 * time.Second
)

// OK is a relay's answer to a published event (NIP-01 `["OK", <id>, <accepted>, <message>]`).
type OK struct {
	Accepted bool
	Message  string
}

// Handlers get what a relay sends besides the answers a caller waits for. Each may be nil.
type Handlers struct {
	Event  func(sub string, e Event)
	Notice func(text string)
	// Closed: the relay ended a subscription that was already running (NIP-01 `["CLOSED", <sub>, <reason>]`).
	Closed func(c *Conn, sub, reason string)
}

// Conn is one websocket to one relay (NIP-01: "Clients SHOULD open a single websocket connection to each relay").
type Conn struct {
	URL      string
	ws       *websocket.Conn
	handlers Handlers
	writeMu  sync.Mutex
	mu       sync.Mutex
	okWait   map[string]chan OK
	subWait  map[string]chan string // the CLOSED reason, or "" for EOSE
	done     chan struct{}
	readErr  error
	pingErr  error // why pingLoop closed the connection, under mu
}

// Dial connects to a relay. The error names the HTTP status of a refused upgrade (a CDN in front of a relay
// answers 503 now and then). observe, when set, gets the Date header of the upgrade's answer when it arrives. A
// redirect is not followed: a relay, or whoever controls its DNS or TLS, cannot send the caller (the node runs as root
// inside the device's network) to another host or port; it fails like a refused upgrade (wire.NoRedirectHTTP, E26).
// The client has no timeout of its own: ctx bounds the dial.
func Dial(ctx context.Context, url string, handlers Handlers, observe func(date string)) (*Conn, error) {
	ws, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: wire.NoRedirectHTTP(0)})
	if resp != nil && observe != nil {
		observe(resp.Header.Get("Date"))
	}
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("websocket upgrade answered %d: %w", resp.StatusCode, err)
		}
		return nil, err
	}
	ws.SetReadLimit(MaxFrameBytes)
	c := &Conn{
		URL: url, ws: ws, handlers: handlers,
		okWait: map[string]chan OK{}, subWait: map[string]chan string{}, done: make(chan struct{}),
	}
	go c.readLoop()
	go c.pingLoop()
	return c, nil
}

// pingLoop pings the relay every PingEvery; a ping without a pong within PingTimeout closes the connection, and
// Err says so.
func (c *Conn) pingLoop() {
	ticker := time.NewTicker(PingEvery)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), PingTimeout)
			err := c.ws.Ping(ctx)
			cancel()
			if err != nil {
				c.mu.Lock()
				c.pingErr = fmt.Errorf("no pong within %v: %w", PingTimeout, err)
				c.mu.Unlock()
				_ = c.ws.CloseNow()
				return
			}
		}
	}
}

// Done is closed when the connection ends; Err then says why.
func (c *Conn) Done() <-chan struct{} { return c.done }

func (c *Conn) Err() error {
	<-c.done
	return c.readErr
}

func (c *Conn) Close() {
	_ = c.ws.Close(websocket.StatusNormalClosure, "")
}

func (c *Conn) send(ctx context.Context, message []any) error {
	frame, err := json.Marshal(message)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.ws.Write(ctx, websocket.MessageText, frame)
}

// Subscribe sends ["REQ", id, filter] and waits for EOSE. A CLOSED instead is an error with the relay's reason.
func (c *Conn) Subscribe(ctx context.Context, id string, filter map[string]any) error {
	wait := make(chan string, 1)
	c.mu.Lock()
	c.subWait[id] = wait
	c.mu.Unlock()
	if err := c.send(ctx, []any{"REQ", id, filter}); err != nil {
		return err
	}
	select {
	case reason := <-wait:
		if reason != "" {
			return fmt.Errorf("the relay closed the subscription: %s", reason)
		}
		return nil
	case <-ctx.Done():
		return fmt.Errorf("no EOSE: %w", ctx.Err())
	case <-c.done:
		return fmt.Errorf("the connection ended before EOSE: %v", c.readErr)
	}
}

// Publish sends ["EVENT", e] and waits for the relay's OK for that id.
func (c *Conn) Publish(ctx context.Context, e Event) (OK, error) {
	wait := make(chan OK, 1)
	c.mu.Lock()
	c.okWait[e.ID] = wait
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.okWait, e.ID)
		c.mu.Unlock()
	}()
	if err := c.send(ctx, []any{"EVENT", e}); err != nil {
		return OK{}, err
	}
	select {
	case ok := <-wait:
		return ok, nil
	case <-ctx.Done():
		return OK{}, fmt.Errorf("no OK: %w", ctx.Err())
	case <-c.done:
		return OK{}, fmt.Errorf("the connection ended before OK: %v", c.readErr)
	}
}

func (c *Conn) readLoop() {
	defer close(c.done)
	for {
		_, data, err := c.ws.Read(context.Background())
		if err != nil {
			c.mu.Lock()
			c.readErr = err
			if c.pingErr != nil {
				c.readErr = c.pingErr
			}
			c.mu.Unlock()
			return
		}
		c.handle(data)
	}
}

// handle reads one relay message; a message that does not parse is skipped, since a relay is trusted for nothing.
func (c *Conn) handle(data []byte) {
	var parts []json.RawMessage
	var kind string
	if json.Unmarshal(data, &parts) != nil || len(parts) == 0 || json.Unmarshal(parts[0], &kind) != nil {
		return
	}
	// text is parts[i] as a string; false when it is missing or is not one, and then the message is skipped.
	text := func(i int) (string, bool) {
		var s string
		if i >= len(parts) || json.Unmarshal(parts[i], &s) != nil {
			return "", false
		}
		return s, true
	}
	switch kind {
	case "EVENT":
		var e Event
		sub, ok := text(1)
		if !ok || len(parts) < 3 || json.Unmarshal(parts[2], &e) != nil {
			return
		}
		if c.handlers.Event != nil {
			c.handlers.Event(sub, e)
		}
	case "OK":
		var accepted bool
		id, ok := text(1)
		message, messageOK := text(3)
		if !ok || !messageOK || len(parts) < 4 || json.Unmarshal(parts[2], &accepted) != nil {
			return
		}
		c.mu.Lock()
		wait := c.okWait[id]
		c.mu.Unlock()
		if wait != nil {
			select {
			case wait <- OK{Accepted: accepted, Message: message}:
			default: // the relay repeated its OK for this id; the first one stands
			}
		}
	case "EOSE", "CLOSED":
		sub, ok := text(1)
		if !ok {
			return
		}
		reason := ""
		if kind == "CLOSED" {
			if len(parts) > 2 { // the reason may be left out, but not be something else than a string
				if reason, ok = text(2); !ok {
					return
				}
			}
			if reason == "" {
				reason = "no reason given"
			}
		}
		c.mu.Lock()
		wait, waiting := c.subWait[sub]
		delete(c.subWait, sub)
		c.mu.Unlock()
		if waiting {
			wait <- reason
		} else if kind == "CLOSED" && c.handlers.Closed != nil {
			c.handlers.Closed(c, sub, reason)
		}
	case "NOTICE":
		notice, ok := text(1)
		if ok && c.handlers.Notice != nil {
			c.handlers.Notice(notice)
		}
	}
}
