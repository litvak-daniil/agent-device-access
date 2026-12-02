package hub

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// Realtime speaks the Phoenix protocol 1.0.0: every frame is a JSON object {topic, event, payload, ref, join_ref}.

const (
	joinRef       = "1"
	maxFrameBytes = 1 << 20 // coder/websocket reads 32 KiB by default; a change carries the whole row, the signed order too
	writeTimeout  = 10 * time.Second
)

// Binding is the one postgres_changes subscription of a channel.
type Binding struct {
	Event  string `json:"event"`
	Schema string `json:"schema"`
	Table  string `json:"table"`
	Filter string `json:"filter,omitempty"`
}

type EventKind string

const (
	Joined     EventKind = "joined"     // the join reply said ok
	Subscribed EventKind = "subscribed" // "Subscribed to PostgreSQL": changes flow from now on
	Changed    EventKind = "changed"    // a postgres_changes frame
	Closed     EventKind = "closed"     // the last event: the socket is closed, Err says why
)

type Event struct {
	Kind   EventKind
	Type   string          // Changed: INSERT, UPDATE or DELETE
	Record json.RawMessage // Changed: the row after the change
	Err    error           // Closed
}

// Channel is one Realtime websocket with one joined channel. It answers nothing itself but sends the heartbeat, and
// it does not reconnect.
type Channel struct {
	conn   *websocket.Conn
	topic  string
	ctx    context.Context
	cancel context.CancelFunc
	tasks  sync.WaitGroup
	refs   atomic.Int64
	ready  chan struct{} // holds a token while events may wait in the queue

	mu        sync.Mutex
	queue     []Event
	closed    bool   // Closed is queued
	reason    error  // the first reason to close
	heartbeat string // the ref of the heartbeat that waits for its reply, "" when none waits
}

type frame struct {
	Topic   string          `json:"topic"`
	Event   string          `json:"event"`
	Payload json.RawMessage `json:"payload"`
	Ref     string          `json:"ref"`
	JoinRef string          `json:"join_ref,omitempty"`
}

// Listen opens the socket and joins one channel with token and binding. ctx bounds the channel's whole life; the
// first events are Joined and then Subscribed.
func (c *Client) Listen(ctx context.Context, token string, binding Binding) (*Channel, error) {
	query := url.Values{"apikey": {c.link.Key}, "vsn": {"1.0.0"}}.Encode()
	conn, _, err := websocket.Dial(ctx, c.link.URL+"/realtime/v1/websocket?"+query, &websocket.DialOptions{HTTPClient: c.http})
	if err != nil {
		return nil, fmt.Errorf("realtime: %w", err)
	}
	conn.SetReadLimit(maxFrameBytes)
	chCtx, cancel := context.WithCancel(ctx)
	// A public topic takes Broadcast from anyone with the publishable key: a random one gets none.
	ch := &Channel{conn: conn, topic: "realtime:hub-" + rand.Text(), ctx: chCtx, cancel: cancel, ready: make(chan struct{}, 1)}
	ch.refs.Store(1) // the join is ref 1
	join, err := json.Marshal(map[string]any{
		"config": map[string]any{
			"broadcast":        map[string]bool{"ack": false, "self": false},
			"presence":         map[string]bool{"enabled": false},
			"postgres_changes": []Binding{binding},
			"private":          false,
		},
		"access_token": token,
	})
	if err == nil {
		err = ch.write(frame{Topic: ch.topic, Event: "phx_join", Payload: join, Ref: joinRef, JoinRef: joinRef})
	}
	if err != nil {
		cancel()
		conn.CloseNow()
		return nil, fmt.Errorf("realtime join: %w", err)
	}
	ch.tasks.Add(2)
	go ch.read()
	go ch.beat(c.heartbeat)
	return ch, nil
}

// Next waits for the next event. Events wait in a queue without a bound, so a caller slow to call Next never stops the
// socket's reading and its heartbeat replies. After Closed, Next returns Closed again.
func (ch *Channel) Next(ctx context.Context) (Event, error) {
	for {
		ch.mu.Lock()
		if len(ch.queue) > 0 {
			event := ch.queue[0]
			if event.Kind != Closed {
				ch.queue = ch.queue[1:]
			}
			ch.mu.Unlock()
			return event, nil
		}
		ch.mu.Unlock()
		select {
		case <-ch.ready:
		case <-ctx.Done():
			return Event{}, ctx.Err()
		}
	}
}

// SetToken sends a new access token on the channel; Realtime closes a channel whose token expired.
func (ch *Channel) SetToken(token string) error {
	payload, err := json.Marshal(map[string]string{"access_token": token})
	if err != nil {
		return err
	}
	return ch.write(frame{Topic: ch.topic, Event: "access_token", Payload: payload, Ref: ch.nextRef(), JoinRef: joinRef})
}

// Close closes the socket and waits for the channel's goroutines; Next then returns Closed.
func (ch *Channel) Close() {
	ch.end(errors.New("closed by this program"))
	ch.tasks.Wait()
}

func (ch *Channel) nextRef() string { return strconv.FormatInt(ch.refs.Add(1), 10) }

func (ch *Channel) write(f frame) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ch.ctx, writeTimeout)
	defer cancel()
	return ch.conn.Write(ctx, websocket.MessageText, data)
}

// push queues an event for Next; nothing is queued after Closed.
func (ch *Channel) push(event Event) {
	ch.mu.Lock()
	if !ch.closed {
		ch.queue = append(ch.queue, event)
		ch.closed = event.Kind == Closed
	}
	ch.mu.Unlock()
	select {
	case ch.ready <- struct{}{}:
	default:
	}
}

// end keeps the first reason and closes the socket, which ends read.
func (ch *Channel) end(reason error) {
	ch.mu.Lock()
	if ch.reason == nil {
		ch.reason = reason
	}
	ch.mu.Unlock()
	ch.cancel()
	ch.conn.CloseNow()
}

func (ch *Channel) read() {
	defer ch.tasks.Done()
	for {
		_, data, err := ch.conn.Read(ch.ctx)
		if err == nil {
			var f frame
			if err = json.Unmarshal(data, &f); err != nil {
				err = fmt.Errorf("a frame is not JSON: %w", err)
			} else {
				err = ch.handle(f)
			}
		} else {
			err = fmt.Errorf("realtime read: %w", err)
		}
		if err != nil {
			ch.end(err)
			ch.mu.Lock()
			reason := ch.reason
			ch.mu.Unlock()
			ch.push(Event{Kind: Closed, Err: reason})
			return
		}
	}
}

// handle returns the reason to close the channel, or nil.
func (ch *Channel) handle(f frame) error {
	if f.Topic == "phoenix" && f.Event == "phx_reply" {
		ch.mu.Lock()
		if f.Ref == ch.heartbeat {
			ch.heartbeat = ""
		}
		ch.mu.Unlock()
		return nil
	}
	if f.Topic != ch.topic {
		return nil
	}
	switch f.Event {
	case "phx_reply":
		var reply struct {
			Status   string          `json:"status"`
			Response json.RawMessage `json:"response"`
		}
		if f.Ref != joinRef {
			return nil
		}
		if json.Unmarshal(f.Payload, &reply) != nil || reply.Status != "ok" {
			return fmt.Errorf("realtime refused the join: %s", f.Payload)
		}
		ch.push(Event{Kind: Joined})
	case "system":
		var message struct {
			Message   string `json:"message"`
			Status    string `json:"status"`
			Extension string `json:"extension"`
		}
		if json.Unmarshal(f.Payload, &message) != nil || message.Status != "ok" {
			return fmt.Errorf("realtime: %s", f.Payload)
		}
		if message.Extension == "postgres_changes" {
			ch.push(Event{Kind: Subscribed})
		}
	case "postgres_changes":
		var change struct {
			Data struct {
				Type   string          `json:"type"`
				Record json.RawMessage `json:"record"`
			} `json:"data"`
		}
		if err := json.Unmarshal(f.Payload, &change); err != nil {
			return fmt.Errorf("realtime sent a change that does not parse: %w", err)
		}
		ch.push(Event{Kind: Changed, Type: change.Data.Type, Record: change.Data.Record})
	case "phx_close":
		return errors.New("realtime closed the channel")
	case "phx_error":
		return errors.New("the channel failed in realtime")
	}
	return nil
}

// beat sends a heartbeat every period and closes the channel when the previous one got no reply.
func (ch *Channel) beat(every time.Duration) {
	defer ch.tasks.Done()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ch.ctx.Done():
			return
		case <-ticker.C:
		}
		ref := ch.nextRef()
		ch.mu.Lock()
		missed := ch.heartbeat != ""
		ch.heartbeat = ref
		ch.mu.Unlock()
		if missed {
			ch.end(fmt.Errorf("realtime sent no heartbeat reply within %s", every))
			return
		}
		if err := ch.write(frame{Topic: "phoenix", Event: "heartbeat", Payload: json.RawMessage(`{}`), Ref: ref}); err != nil {
			ch.end(fmt.Errorf("realtime heartbeat: %w", err))
			return
		}
	}
}
