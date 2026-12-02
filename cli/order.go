package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/litvak-daniil/agent-device-access/hub"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// The delays of an order's wait (CONTRACT.md, "An order's life"); tests shorten them.
var (
	ringAfter   = 5 * time.Second  // not taken this long after /order answered: ring the device's doorbell
	ringEvery   = 30 * time.Second // and again while it stays new
	answerGrace = 30 * time.Second // a taken order's answer may come until exp + timeout_s + answerGrace
)

// placed is POST /order's reply; LastSeen is 0 when the device was never seen.
type placed struct {
	OrderID  string  `json:"order_id"`
	Exp      float64 `json:"exp"`
	HostKey  string  `json:"host_key"`
	LastSeen float64 `json:"last_seen"`
}

// maxOrderLife bounds exp - issued_at of a signed order (CONTRACT.md: 300 s), so that a hub's slip cannot make the CLI
// wait for days.
const maxOrderLife = time.Hour

// orderWait follows one order from its row in hub_orders to its answer. Its socket's frames are only doorbells: it
// acts on the row it then reads.
//
// Its deadlines are on the local clock and do not depend on it agreeing with the hub's: exp is the moment /order
// answered plus the order's life, exp - issued_at of the signed order, both of the hub's clock.
type orderWait struct {
	e           *env
	c           *hub.Client
	s           hub.Session
	ctx         context.Context
	ch          *hub.Channel
	device      string
	timeout     time.Duration
	placed      placed
	placedAt    time.Time // when /order answered, on the local clock
	exp         time.Time // the order's exp on the local clock; zero until the first read of its row
	status      string
	reconnected bool
}

// order asks the hub to sign an order and waits for the device's answer, which it takes only when the device's node
// key signed it for this order. timeoutS is exec's timeout_s, 0 for info.
func (e *env) order(device, kind string, args map[string]any, agent string, timeoutS int) (wire.Answer, error) {
	c, s, err := e.connect()
	if err != nil {
		return wire.Answer{}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &orderWait{e: e, c: c, s: s, ctx: ctx, device: device, timeout: time.Duration(timeoutS) * time.Second, status: "new"}
	listening := make(chan error, 1)
	go func() { listening <- w.listen() }()
	body := map[string]any{"device": device, "kind": kind, "args": args}
	if agent != "" {
		body["agent"] = agent
	}
	err = c.Function(ctx, s.AccessToken, http.MethodPost, "/order", body, &w.placed)
	w.placedAt = time.Now()
	if err != nil {
		cancel()
	}
	listenErr := <-listening
	defer func() {
		if w.ch != nil {
			w.ch.Close()
		}
	}()
	if err != nil {
		return wire.Answer{}, refused(err)
	}
	if !wire.IDPattern.MatchString(w.placed.OrderID) {
		return wire.Answer{}, fmt.Errorf("the hub's reply to /order names the order %q, which is not 32 hex characters", w.placed.OrderID)
	}
	if _, err := wire.PublicKey(w.placed.HostKey); err != nil {
		return wire.Answer{}, fmt.Errorf("the hub's reply to /order names the node key %q of %s: %w", w.placed.HostKey, device, err)
	}
	// The first read gives the order's life, so the deadlines; reconnect reads too.
	if listenErr != nil {
		err = w.reconnect(listenErr)
	} else {
		err = w.read()
	}
	if err != nil {
		return wire.Answer{}, err
	}
	return w.wait()
}

func (w *orderWait) listen() error {
	binding := hub.Binding{Event: "UPDATE", Schema: "public", Table: "hub_orders", Filter: "asked_by=eq." + w.s.UserID}
	ch, err := w.c.Listen(w.ctx, w.s.AccessToken, binding)
	w.ch = ch
	return err
}

// wait reads the row after "Subscribed to PostgreSQL" and on every frame about the order, rings while the order stays
// new, and reads it once more before it gives up. A taken order may wait for the orders taken with it (one runs at a
// time), but each starts before its exp or is refused at once: its answer is due by exp + timeout_s + answerGrace.
func (w *orderWait) wait() (wire.Answer, error) {
	ringAt, rung := w.placedAt.Add(ringAfter), false
	for {
		switch w.status {
		case "answered":
			return w.answer()
		case "expired":
			return wire.Answer{}, fmt.Errorf("expired: %s did not take the order in time", w.device)
		}
		end := w.exp
		if w.status == "taken" {
			end = w.exp.Add(w.timeout + answerGrace)
		}
		refreshAt := time.Unix(w.s.ExpiresAt, 0).Add(-refreshBefore)
		now := time.Now()
		var err error
		switch {
		case !now.Before(end):
			before := w.status
			if err = w.read(); err == nil && w.status == before {
				if before == "new" {
					return wire.Answer{}, fmt.Errorf("expired: %s did not take the order in time", w.device)
				}
				return wire.Answer{}, fmt.Errorf("taken, no answer: %s took order %s and sent no answer within %s of its expiry",
					w.device, w.placed.OrderID, durationText(w.timeout+answerGrace))
			}
		case w.status == "new" && !now.Before(ringAt):
			err = w.ring(!rung)
			ringAt, rung = now.Add(ringEvery), true
		case !now.Before(refreshAt):
			err = w.refresh()
		case w.status == "new":
			err = w.next(earliest(end, refreshAt, ringAt))
		default:
			err = w.next(earliest(end, refreshAt))
		}
		if err != nil {
			return wire.Answer{}, err
		}
	}
}

func earliest(first time.Time, others ...time.Time) time.Time {
	for _, other := range others {
		if other.Before(first) {
			first = other
		}
	}
	return first
}

// next handles the next event of the socket, or returns at wake.
func (w *orderWait) next(wake time.Time) error {
	ctx, cancel := context.WithDeadline(w.ctx, wake)
	defer cancel()
	event, err := w.ch.Next(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	if err != nil {
		return err
	}
	switch event.Kind {
	case hub.Subscribed:
		return w.read()
	case hub.Changed:
		var row struct {
			OrderID string `json:"order_id"`
		}
		if json.Unmarshal(event.Record, &row) == nil && row.OrderID == w.placed.OrderID {
			return w.read()
		}
	case hub.Closed:
		return w.reconnect(event.Err)
	}
	return nil
}

// reconnect opens the socket once more after it closed, and reads the row: a change may have come meanwhile.
func (w *orderWait) reconnect(why error) error {
	if w.reconnected {
		return fmt.Errorf("the hub's realtime closed twice (%v); order %s may still run on %s", why, w.placed.OrderID, w.device)
	}
	w.reconnected = true
	if w.ch != nil {
		w.ch.Close()
	}
	if err := w.listen(); err != nil {
		return fmt.Errorf("the hub's realtime closed (%v) and does not open again (%w); order %s may still run on %s", why, err, w.placed.OrderID, w.device)
	}
	return w.read()
}

// refresh renews the session before its access token expires and gives the socket the new one, as Realtime closes a
// channel whose token expired.
func (w *orderWait) refresh() error {
	s, err := w.e.fresh(w.c, w.s)
	if err != nil {
		return err
	}
	w.s = s
	if err := w.ch.SetToken(s.AccessToken); err != nil {
		return w.reconnect(err)
	}
	return nil
}

// ring rings the device's doorbell again; order_ring answers the order's status.
func (w *orderWait) ring(say bool) error {
	var status string
	if err := w.c.RPC(w.ctx, w.s.AccessToken, "order_ring", map[string]string{"p_order_id": w.placed.OrderID}, &status); err != nil {
		return refused(err)
	}
	if status != "new" {
		return w.read()
	}
	if say {
		w.e.out.say("%s has not taken the order yet (last seen %s); waiting until %s", w.device, seenText(w.placed.LastSeen),
			w.exp.UTC().Format("15:04:05 UTC"))
	}
	return nil
}

// read reads the order's row; its signed order must name the device and the node key /order answered.
func (w *orderWait) read() error {
	var rows []struct {
		Status string `json:"status"`
		Signed string `json:"signed"`
	}
	if err := w.c.Select(w.ctx, w.s.AccessToken, "hub_orders", "order_id=eq."+w.placed.OrderID+"&select=status,signed", &rows); err != nil {
		return refused(err)
	}
	if len(rows) != 1 {
		return fmt.Errorf("the hub shows no order %s any more: the device or your login was removed meanwhile", w.placed.OrderID)
	}
	var order wire.Order
	if wire.Peek(rows[0].Signed, &order) != nil || order.OrderID != w.placed.OrderID || order.Host != w.device ||
		order.HostKey != w.placed.HostKey || order.Exp != w.placed.Exp {
		return fmt.Errorf("the hub's order %s does not name %s, the node key and the exp its reply to /order named", w.placed.OrderID, w.device)
	}
	if w.exp.IsZero() {
		lifeS := order.Exp - order.IssuedAt
		if !(lifeS > 0 && lifeS <= maxOrderLife.Seconds()) {
			return fmt.Errorf("the hub's order %s lives %v s from issued_at to exp, not more than 0 and at most %s", w.placed.OrderID,
				lifeS, durationText(maxOrderLife))
		}
		w.exp = w.placedAt.Add(time.Duration(lifeS * float64(time.Second)))
	}
	w.status = rows[0].Status
	return nil
}

func (w *orderWait) answer() (wire.Answer, error) {
	var rows []struct {
		Signed string `json:"signed"`
	}
	if err := w.c.Select(w.ctx, w.s.AccessToken, "hub_answers", "order_id=eq."+w.placed.OrderID+"&select=signed", &rows); err != nil {
		return wire.Answer{}, refused(err)
	}
	if len(rows) != 1 {
		return wire.Answer{}, fmt.Errorf("order %s is answered, but the hub shows no answer", w.placed.OrderID)
	}
	key, _ := wire.PublicKey(w.placed.HostKey) // checked when /order answered
	answer, err := wire.OpenAnswer(key, rows[0].Signed)
	if err != nil {
		return wire.Answer{}, fmt.Errorf("the answer to order %s is not signed by %s's node key (%v): it is not taken", w.placed.OrderID, w.device, err)
	}
	if answer.OrderID != w.placed.OrderID || answer.Host != w.device {
		return wire.Answer{}, fmt.Errorf("the answer %s's node key signed is for order %q of %q, not for order %s: it is not taken",
			w.device, answer.OrderID, answer.Host, w.placed.OrderID)
	}
	return answer, nil
}
