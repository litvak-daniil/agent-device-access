package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/litvak-daniil/agent-device-access/hub"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// Version is the build's version, set with -ldflags "-X github.com/litvak-daniil/agent-device-access/node.Version=<v>".
var Version = "dev"

const (
	maxOrderFutureS = 60
	maxSleepS       = 3600
)

type Node struct {
	cfg     Config
	owner   ed25519.PublicKey
	priv    ed25519.PrivateKey
	nodeKey string
	store   *Store
	hub     *hub.Client
	clock   hubClock

	mu      sync.Mutex
	login   login
	signing sync.Mutex

	up   atomic.Bool   // the Realtime channel is joined
	ring chan struct{} // holds a token while a take is wanted

	// Read and written by the worker only, once open has returned.
	answers  map[string]answerRecord
	prunedAt float64    // the hub's time of the last pruneAnswers
	unsent   []delivery // the answer of running.json, made before the node was logged in

	socketFailures, takeFailures, answerFailures, loginFailures, healthFailures outageLog
}

// delivery is an answer for node_answer: orderID is the hub row's id, which may differ from the id the answer carries.
type delivery struct {
	orderID string
	answer  string
}

// open loads the state in dir and answers an order a restart cut; it needs no network.
func open(dir string) (*Node, error) {
	cfg, err := loadConfig(dir)
	if err != nil {
		return nil, err
	}
	priv, err := readNodeKey(dir)
	if err != nil {
		return nil, fmt.Errorf("the node key: %w; join makes it", err)
	}
	session, err := loadLogin(dir)
	if err != nil {
		return nil, err
	}
	store, err := openStore(dir)
	if err != nil {
		return nil, err
	}
	answers, err := store.loadAnswers()
	if err != nil {
		return nil, err
	}
	latest, err := store.loadHubTime()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", hubTimeFile, err)
	}
	if err := store.checkJournal(); err != nil {
		return nil, err
	}
	owner, _ := wire.PublicKey(cfg.OwnerKey) // loadConfig checked it
	n := &Node{
		cfg: cfg, owner: owner, priv: priv, nodeKey: publicKeyText(priv), store: store,
		hub:   hub.New(hub.Link{URL: cfg.Hub, Key: cfg.HubKey}),
		login: session, ring: make(chan struct{}, 1), answers: answers,
		socketFailures: outageLog{what: "the hub's Realtime socket"}, takeFailures: outageLog{what: "node_take"},
		answerFailures: outageLog{what: "node_answer"}, loginFailures: outageLog{what: "the login to the hub"},
		healthFailures: outageLog{what: "the health address " + cfg.HealthAddr},
	}
	n.clock.latest = time.Unix(0, int64(latest*1e9))
	if err := n.pruneAnswers(); err != nil {
		return nil, err
	}
	if err := n.recoverRunning(); err != nil {
		return nil, fmt.Errorf("%s: %w", runningFile, err)
	}
	return n, nil
}

// pruneAnswers drops the answers whose exp is more than answerKeptFor before the latest hub time, at most once per
// answerKeptFor. The hub's, not the local clock: no order checked against a later time can repeat a dropped answer.
func (n *Node) pruneAnswers() error {
	latest := unixSeconds(n.clock.latestTime())
	if latest < n.prunedAt+answerKeptFor {
		return nil
	}
	n.prunedAt = latest
	before := len(n.answers)
	maps.DeleteFunc(n.answers, func(_ string, record answerRecord) bool { return record.Exp < latest-answerKeptFor })
	if len(n.answers) == before {
		return nil
	}
	return n.store.writeAnswers(n.answers)
}

// A leftover running.json is an order whose answer was not delivered: its stored answer goes out again; Node checks 0-1,
// whose answer is not stored, refuse it again with the same answer; else a restart cut it, and it is answered
// "interrupted" and never run again.
func (n *Node) recoverRunning() error {
	row, found, err := n.store.loadRunning()
	if err != nil || !found {
		return err
	}
	id, kind, _ := wire.PeekOrder(row.Signed)
	answer := wire.Answer{V: wire.Version, Typ: "answer", OrderID: id, Host: n.cfg.Name, Decision: "interrupted",
		Reason: "node restarted while running"}
	var order *wire.Order
	if opened, refusal := n.checkSigned(row.Signed); refusal != "" {
		answer.Decision, answer.Reason = "refused", refusal
	} else {
		order, answer.Sender = &opened, &opened.Sub
		if stored, done := n.answers[opened.OrderID]; done {
			n.unsent = append(n.unsent, delivery{row.OrderID, stored.Answer})
			return nil
		}
	}
	signed, err := n.finish(answer, kind, order)
	if err != nil {
		return err
	}
	n.unsent = append(n.unsent, delivery{row.OrderID, signed})
	return nil
}

// process makes the Node checks in their order, runs the order when they pass, and returns the signed answer. An
// error is a write to the state that failed.
func (n *Node) process(ctx context.Context, row takenOrder) (string, error) {
	if err := n.store.saveRunning(row); err != nil {
		return "", err
	}
	id, kind, _ := wire.PeekOrder(row.Signed)
	answer := wire.Answer{V: wire.Version, Typ: "answer", OrderID: id, Host: n.cfg.Name, Decision: "refused"}
	order, refusal := n.checkSigned(row.Signed)
	if refusal != "" {
		answer.Reason = refusal
		return n.finish(answer, kind, nil)
	}
	answer.Sender = &order.Sub
	if answer.Reason = n.check(order); answer.Reason != "" {
		return n.finish(answer, kind, &order)
	}
	if stored, seen := n.answers[order.OrderID]; seen {
		var first wire.Answer
		_ = wire.Peek(stored.Answer, &first) // the node signed it
		return stored.Answer, n.record(first, kind, "a repeat, the first answer is sent again")
	}
	result := n.execute(ctx, order)
	answer.Decision, answer.Reason, answer.Output, answer.ExitCode = result.decision, result.reason, result.output, result.exitCode
	return n.finish(answer, kind, &order)
}

// checkSigned is Node checks 0-1: the order opened with the owner key, or the reason they refuse it with.
func (n *Node) checkSigned(signed string) (wire.Order, string) {
	if _, _, ok := wire.PeekOrder(signed); !ok {
		return wire.Order{}, "bad order"
	}
	order, err := wire.OpenOrder(n.owner, signed)
	if err != nil {
		return wire.Order{}, "bad order signature"
	}
	return order, ""
}

// check is Node checks 2-4.
func (n *Node) check(order wire.Order) string {
	now := unixSeconds(n.clock.now())
	switch {
	case order.Host != n.cfg.Name || order.HostKey != n.nodeKey:
		return "wrong host"
	case order.Exp <= now:
		return "order expired"
	case order.IssuedAt > now+maxOrderFutureS:
		return "order from the future"
	case !slices.Contains(n.cfg.Kinds, order.Kind):
		return "kind not allowed on this host"
	}
	return ""
}

// finish signs the answer and writes it, then the journal. The answer of an order whose signature did not check is not
// kept: no repeat of it can pass check 1.
func (n *Node) finish(answer wire.Answer, kind string, order *wire.Order) (string, error) {
	signed, err := wire.Sign(n.priv, answer)
	if err != nil {
		return "", err
	}
	if _, seen := n.answers[answer.OrderID]; order != nil && !seen {
		record := answerRecord{OrderID: answer.OrderID, Answer: signed, Exp: order.Exp}
		if err := n.store.appendLine(answersFile, record); err != nil {
			return "", err
		}
		n.answers[answer.OrderID] = record
	}
	return signed, n.record(answer, kind, "")
}

// record writes the journal line and logs the order. The id and the kind may come from an unchecked payload: %q keeps
// a newline in them from forging a log line.
func (n *Node) record(answer wire.Answer, kind, note string) error {
	entry := journalEntry{At: unixSeconds(time.Now()), OrderID: answer.OrderID, Sender: answer.Sender, Kind: kind,
		Decision: answer.Decision, Reason: answer.Reason}
	if err := n.store.appendLine(journalFile, entry); err != nil {
		return err
	}
	sender := "an unchecked sender"
	if answer.Sender != nil {
		sender = *answer.Sender
	}
	line := fmt.Sprintf("order %q %q from %s: %s %s", answer.OrderID, kind, sender, answer.Decision, answer.Reason)
	if note != "" {
		line += " (" + note + ")"
	}
	log.Print(line)
	return nil
}

type outcome struct {
	decision string // accepted, refused or interrupted
	reason   string
	output   string
	exitCode *int
}

func accepted(output string) outcome { return outcome{decision: "accepted", output: output} }

var badArgs = outcome{decision: "refused", reason: "bad args"}

// The reason of an order a stop of the node (SIGTERM, Ctrl-C) cut.
const stoppedWhileRunning = "node stopped while running"

// execute runs an order that passed checks 0-5, until ctx ends; check 6 is each kind's own.
func (n *Node) execute(ctx context.Context, order wire.Order) outcome {
	switch order.Kind {
	case "echo":
		var text *string
		if json.Unmarshal(order.Args["text"], &text) != nil || text == nil {
			return badArgs
		}
		return accepted(*text)
	case "sleep":
		// Printed as it came in: 3 -> "slept 3s", 0.5 -> "slept 0.5s".
		literal := strings.TrimSpace(string(order.Args["seconds"]))
		seconds, err := strconv.ParseFloat(literal, 64)
		if err != nil || math.IsNaN(seconds) || seconds < 0 || seconds > maxSleepS {
			return badArgs
		}
		if !sleep(ctx, time.Duration(seconds*float64(time.Second))) {
			return outcome{decision: "interrupted", reason: stoppedWhileRunning}
		}
		return accepted(fmt.Sprintf("slept %ss", literal))
	case "info":
		return accepted(systemInfoText())
	case "exec":
		args, ok := parseExecArgs(order.Args)
		if !ok {
			return badArgs
		}
		return runExec(ctx, args)
	}
	return outcome{decision: "refused", reason: "kind not allowed on this host"}
}
