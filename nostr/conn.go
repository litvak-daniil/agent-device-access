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

// MaxFrameBytes caps one relay message; an answer chunk event is about 55 KB.
const MaxFrameBytes = 1 << 20

// A connection that died without a close (uplink moved, device suspended) ends within PingEvery + PingTimeout.
const (
	PingEvery   = 30 * time.Second
	PingTimeout = 10 * time.Second
)

type OK struct {
	Accepted bool
	Message  string
}

type Handlers struct {
	Event  func(sub string, e Event)
	Notice func(text string)
	Closed func(c *Conn, sub, reason string)
}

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
	pingErr  error
}

// Dial follows no redirect: a relay must not send the node, root inside the device's network, to another host.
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

func (c *Conn) handle(data []byte) {
	var parts []json.RawMessage
	var kind string
	if json.Unmarshal(data, &parts) != nil || len(parts) == 0 || json.Unmarshal(parts[0], &kind) != nil {
		return
	}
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
			default: // a repeated OK; the first one stands
			}
		}
	case "EOSE", "CLOSED":
		sub, ok := text(1)
		if !ok {
			return
		}
		reason := ""
		if kind == "CLOSED" {
			if len(parts) > 2 {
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
