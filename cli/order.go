package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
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

// orderWait follows one order to its answer. Its deadlines are on the local clock: exp is when /order answered plus
// exp - issued_at of the signed order.
type orderWait struct {
	e         *env
	c         *hub.Client
	device    string
	timeout   time.Duration
	placedAt  time.Time
	exp       time.Time // zero until the first read of the row
	status    string
	readErr   error // the last read's failure to reach the hub; nil once a read reached it
	readFails int
	doorbell  chan struct{} // rung when the row may have changed: the wait reads it

	mu     sync.Mutex // listen runs on its own goroutine
	s      hub.Session
	ch     *hub.Channel // nil while closed
	placed placed       // written once, before the first read
}

// order asks the hub to sign an order and waits for the device's answer, which it takes only when the device's node
// key signed it for this order. timeoutS is exec's timeout_s, 0 for info.
func (e *env) order(device, kind string, args map[string]any, agent string, timeoutS int) (wire.Answer, error) {
	c, s, err := e.connect()
	if err != nil {
		return wire.Answer{}, err
	}
	w := &orderWait{e: e, c: c, s: s, device: device, timeout: time.Duration(timeoutS) * time.Second, status: "new",
		doorbell: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	var listener sync.WaitGroup
	listener.Go(func() { w.listen(ctx) }) // the channel opens while /order signs the order
	defer listener.Wait()
	defer cancel()
	body := map[string]any{"device": device, "kind": kind, "args": args}
	if agent != "" {
		body["agent"] = agent
	}
	var p placed
	if err := c.Function(context.Background(), s.AccessToken, http.MethodPost, "/order", body, &p); err != nil {
		return wire.Answer{}, refused(err)
	}
	w.placedAt = time.Now()
	w.mu.Lock()
	w.placed = p
	w.mu.Unlock()
	if !wire.IDPattern.MatchString(p.OrderID) {
		return wire.Answer{}, fmt.Errorf("the hub's reply to /order names the order %q, which is not 32 hex characters", p.OrderID)
	}
	if _, err := wire.PublicKey(p.HostKey); err != nil {
		return wire.Answer{}, fmt.Errorf("the hub's reply to /order names the node key %q of %s: %w", p.HostKey, device, err)
	}
	if err := w.read(); err != nil { // the first read gives the order's life, so the deadlines
		return wire.Answer{}, err
	}
	return w.wait()
}

func (w *orderWait) session() hub.Session {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.s
}

func (w *orderWait) ringDoorbell() {
	select {
	case w.doorbell <- struct{}{}:
	default:
	}
}

// listen keeps the order's channel open until ctx ends, and rings the doorbell on "Subscribed to PostgreSQL", on a
// change of the order and after each attempt to open the channel again.
func (w *orderWait) listen(ctx context.Context) {
	binding := hub.Binding{Event: "UPDATE", Schema: "public", Table: "hub_orders", Filter: "asked_by=eq." + w.session().UserID}
	failures := 0
	for attempt := 0; ; attempt++ {
		ch, err := w.c.Listen(ctx, w.session().AccessToken, binding)
		if attempt > 0 {
			w.ringDoorbell() // the row may have changed while the channel was closed
		}
		if err == nil && w.follow(ctx, ch) {
			failures = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(hub.Backoff(failures)):
			failures++
		}
	}
}

// follow reads ch's events until it closes or ctx ends, and says whether ch was joined.
func (w *orderWait) follow(ctx context.Context, ch *hub.Channel) (joined bool) {
	w.mu.Lock()
	w.ch = ch
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.ch = nil
		w.mu.Unlock()
		ch.Close()
	}()
	for {
		event, err := ch.Next(ctx)
		if err != nil || event.Kind == hub.Closed {
			return joined
		}
		switch event.Kind {
		case hub.Joined:
			joined = true
		case hub.Subscribed:
			w.ringDoorbell()
		case hub.Changed:
			var row struct {
				OrderID string `json:"order_id"`
			}
			w.mu.Lock()
			ours := json.Unmarshal(event.Record, &row) == nil && row.OrderID == w.placed.OrderID
			w.mu.Unlock()
			if ours {
				w.ringDoorbell()
			}
		}
	}
}

// wait reads the row on the doorbell, rings the device while the order stays new, and reads the row once more at the
// deadline. The device starts an order when it takes it, so a taken order's answer is due by exp + timeout_s +
// answerGrace; an order still new at exp expired.
func (w *orderWait) wait() (wire.Answer, error) {
	ringAt, rung := w.placedAt.Add(ringAfter), false
	for {
		switch w.status {
		case "answered":
			return w.answer()
		case "expired":
			return wire.Answer{}, w.expired()
		}
		deadline := w.exp
		if w.status == "taken" {
			deadline = w.exp.Add(w.timeout + answerGrace)
		}
		var ringing <-chan time.Time // nil, so never ready, unless the order is new
		if w.status == "new" {
			ringing = time.After(time.Until(ringAt))
		}
		refreshAt := time.Unix(w.session().ExpiresAt, 0).Add(-refreshBefore)
		var err error
		select {
		case <-w.doorbell:
			err = w.read()
		case <-ringing:
			err = w.ring(!rung)
			ringAt, rung = time.Now().Add(ringEvery), true
		case <-time.After(time.Until(refreshAt)):
			err = w.refresh()
		case <-time.After(time.Until(deadline)):
			err = w.lastRead()
		}
		if err != nil {
			return wire.Answer{}, err
		}
	}
}

// lastRead reads the row at the deadline; the wait goes on only when its status changed.
func (w *orderWait) lastRead() error {
	before := w.status
	if err := w.read(); err != nil {
		return err
	}
	switch {
	case w.readErr != nil:
		return fmt.Errorf("the hub could not be reached to read order %s by its deadline: %w", w.placed.OrderID, w.readErr)
	case w.status != before:
		return nil
	case before == "new":
		return w.expired()
	}
	return fmt.Errorf("taken, no answer: %s took order %s and sent no answer within %s of its expiry",
		w.device, w.placed.OrderID, durationText(w.timeout+answerGrace))
}

func (w *orderWait) expired() error {
	return fmt.Errorf("expired: %s did not take the order in time: it was away or busy with another order", w.device)
}

// refresh renews the session and gives the open channel the new token, as Realtime closes a channel whose token
// expired.
func (w *orderWait) refresh() error {
	s, err := w.e.fresh(w.c, w.session())
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.s = s
	if w.ch != nil && w.ch.SetToken(s.AccessToken) != nil {
		w.ch.Close() // listen opens it again with the new token
	}
	return nil
}

// ring calls order_ring, which rings the device's doorbell again and answers the order's status. A ring that does not
// reach the hub waits for the next.
func (w *orderWait) ring(say bool) error {
	var status string
	err := w.c.RPC(context.Background(), w.session().AccessToken, "order_ring", map[string]string{"p_order_id": w.placed.OrderID}, &status)
	switch {
	case err != nil && !hub.Final(err):
		return nil
	case hub.Status(err) == http.StatusBadRequest:
		return w.read() // "not your order": the order is gone, and the read of its row says so
	case err != nil:
		return refused(err)
	case status != "new":
		return w.read()
	}
	if say {
		w.e.out.say("%s has not taken the order yet (last seen %s); waiting until %s", w.device, seenText(w.placed.LastSeen),
			w.exp.UTC().Format("15:04:05 UTC"))
	}
	return nil
}

// read reads the order's row and takes its status. Once the deadlines are known, a read that does not reach the hub
// rings the doorbell after a backoff, until the wait ends.
func (w *orderWait) read() error {
	var rows []orderRow
	err := w.c.Select(context.Background(), w.session().AccessToken, "hub_orders",
		"order_id=eq."+w.placed.OrderID+"&select=status,signed", &rows)
	if err != nil && !hub.Final(err) && !w.exp.IsZero() {
		w.readErr = err
		time.AfterFunc(hub.Backoff(w.readFails), w.ringDoorbell)
		w.readFails++
		return nil
	}
	if err != nil {
		return refused(err)
	}
	w.readErr, w.readFails = nil, 0
	return w.apply(rows)
}

type orderRow struct {
	Status string `json:"status"`
	Signed string `json:"signed"`
}

// apply takes the status of the row read; its signed order must name the device, the node key and the exp /order
// answered.
func (w *orderWait) apply(rows []orderRow) error {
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
	if err := w.c.Select(context.Background(), w.session().AccessToken, "hub_answers", "order_id=eq."+w.placed.OrderID+"&select=signed", &rows); err != nil {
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
