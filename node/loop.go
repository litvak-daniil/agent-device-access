package node

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/litvak-daniil/agent-device-access/hub"
)

var reconnectBackoff = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}

func backoff(failures int) time.Duration {
	return reconnectBackoff[min(failures, len(reconnectBackoff)-1)]
}

// sleep is false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// serve logs in, then listens for the doorbell while the worker takes and runs the orders, until ctx ends.
func (n *Node) serve(ctx context.Context) {
	var worker sync.WaitGroup
	worker.Go(func() { n.work(ctx) })
	n.signInUntilDone(ctx)
	n.listen(ctx)
	worker.Wait()
}

// ringWorker asks the worker for a take; rings while one is wanted already count as one.
func (n *Node) ringWorker() {
	select {
	case n.ring <- struct{}{}:
	default:
	}
}

// listen keeps a Realtime channel open, reconnecting after every close.
func (n *Node) listen(ctx context.Context) {
	for failures := 0; ctx.Err() == nil; failures++ {
		if n.untilRefresh() <= 0 {
			n.signInUntilDone(ctx)
		}
		joined, err := n.listenOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if joined {
			failures = 0
		}
		n.socketFailures.failed(err, time.Now())
		sleep(ctx, backoff(failures))
	}
}

// listenOnce returns when the channel closes, with the reason, and whether it was joined.
func (n *Node) listenOnce(ctx context.Context) (joined bool, err error) {
	session := n.currentLogin()
	binding := hub.Binding{Event: "*", Schema: "public", Table: "hub_orders", Filter: "device=eq." + session.UserID}
	ch, err := n.hub.Listen(ctx, session.AccessToken, binding)
	if err != nil {
		return false, err
	}
	defer ch.Close()
	defer n.up.Store(false)
	n.ringWorker()
	for {
		wait, cancel := context.WithTimeout(ctx, min(n.untilRefresh(), refreshCheckEvery))
		event, err := ch.Next(wait)
		cancel()
		if ctx.Err() != nil {
			return joined, ctx.Err()
		}
		if err != nil && n.untilRefresh() > 0 {
			continue
		}
		if err != nil {
			n.signInUntilDone(ctx)
			if err := ch.SetToken(n.currentLogin().AccessToken); err != nil {
				return joined, err
			}
			continue
		}
		switch event.Kind {
		case hub.Joined:
			joined = true
			n.up.Store(true)
			n.socketFailures.succeeded(time.Now())
			n.ringWorker()
		case hub.Subscribed:
			n.ringWorker()
		case hub.Changed:
			var row struct {
				Status string `json:"status"`
			}
			if json.Unmarshal(event.Record, &row) == nil && row.Status == "new" {
				n.ringWorker()
			}
		case hub.Closed:
			return joined, event.Err
		}
	}
}

// work takes on each ring and runs what it took one order at a time, in the hub's order.
func (n *Node) work(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.ring:
		}
		if ctx.Err() != nil { // the select picks at random when both are ready
			return
		}
		for _, d := range n.unsent {
			n.deliver(ctx, d)
		}
		n.unsent = nil
		orders, err := n.take(ctx)
		if hubStatus(err) == http.StatusUnauthorized { // the session ended before its time, after a sleep say
			n.signInUntilDone(ctx)
			n.ringWorker()
		}
		if err != nil {
			n.takeFailures.failed(err, time.Now())
			continue
		}
		n.takeFailures.succeeded(time.Now())
		for _, row := range orders {
			answer, err := n.process(ctx, row)
			if err != nil {
				// Going on would let the next order overwrite running.json; a restart answers this one "interrupted".
				log.Fatalf("order %q: cannot write the state: %v", row.OrderID, err)
			}
			n.deliver(ctx, delivery{row.OrderID, answer})
		}
		if len(orders) > 0 {
			n.ringWorker() // node_take hands out one order: the next may wait
		}
	}
}

func (n *Node) take(ctx context.Context) ([]takenOrder, error) {
	var reply struct {
		Now    float64      `json:"now"`
		Orders []takenOrder `json:"orders"`
	}
	sent := time.Now()
	err := n.hub.RPC(ctx, n.currentLogin().AccessToken, "node_take", map[string]string{"p_version": Version}, &reply)
	if err != nil {
		return nil, err
	}
	if n.clock.observe(sent, time.Now(), reply.Now) {
		if err := n.store.saveHubTime(reply.Now); err != nil {
			log.Fatalf("%s: cannot write the state: %v", hubTimeFile, err)
		}
	}
	if err := n.pruneAnswers(); err != nil {
		log.Fatalf("%s: cannot write the state: %v", answersFile, err)
	}
	return reply.Orders, nil
}

// deliver calls node_answer until the hub takes the answer or refuses it, then removes running.json. After a stop it
// tries once; an answer the node could not deliver before it stopped goes out after the restart.
func (n *Node) deliver(ctx context.Context, d delivery) {
	for failures := 0; ; failures++ {
		args := map[string]string{"p_order_id": d.orderID, "p_signed": d.answer}
		err := n.hub.RPC(context.WithoutCancel(ctx), n.currentLogin().AccessToken, "node_answer", args, nil)
		if err == nil || refusedByHub(err, http.StatusUnauthorized) { // a 401 ends with the session's refresh
			if err != nil {
				log.Printf("order %q: the hub refused its answer: %v", d.orderID, err)
			}
			n.answerFailures.succeeded(time.Now())
			if err := n.store.removeFile(runningFile); err != nil {
				log.Fatalf("order %q: cannot write the state: %v", d.orderID, err)
			}
			return
		}
		n.answerFailures.failed(err, time.Now())
		if !sleep(ctx, backoff(failures)) {
			return
		}
	}
}
