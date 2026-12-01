package node

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	maxOrderAgeS    = 600
	maxOrderFutureS = 60
	maxSleepS       = 3600 // the contract sets no limit; this keeps a typo from blocking the node for days
)

// outcome is what checking and running one order produced.
type outcome struct {
	decision string // accepted, refused or interrupted
	reason   string
	output   string
	exitCode *int
}

func accepted(output string) outcome { return outcome{decision: "accepted", output: output} }

func refused(reason string) outcome { return outcome{decision: "refused", reason: reason} }

type JournalEntry struct {
	At       float64 `json:"at"`
	OrderID  string  `json:"order_id"`
	Sender   *string `json:"sender"`
	Kind     string  `json:"kind"`
	Decision string  `json:"decision"`
	Reason   string  `json:"reason"`
	Path     string  `json:"path"`
}

// storedAnswer is the first answer to an order, the reply key of the copy it answered, and the sha256 of that copy's
// signed order. Only a byte-identical copy gets the stored answer back, sealed to the stored key: anyone who learns an
// order id (the journal names them) could otherwise read the output with a payload of their own.
type storedAnswer struct {
	answer    string
	reply     string
	orderHash string
}

func orderHash(signedOrder string) string {
	sum := sha256.Sum256([]byte(signedOrder))
	return hex.EncodeToString(sum[:])
}

type Node struct {
	cfg         Config
	priv        ed25519.PrivateKey
	pub         ed25519.PublicKey
	transport   keys.Transport
	store       *Store
	revocations *Revocations
	clock       *clock.Clock

	// mu serves one order at a time, from the channel and from the direct port alike.
	mu      sync.Mutex
	handled map[string]storedAnswer
	runs    int // how many orders were executed since start (tests read it)

	journalMu sync.Mutex
	journal   []JournalEntry
}

// newNode loads the state from disk and settles an order that a restart cut off (see recoverRunning).
func newNode(cfg Config, priv ed25519.PrivateKey, store *Store, clk *clock.Clock) (*Node, error) {
	transport, err := keys.Derive(priv.Seed())
	if err != nil {
		return nil, err
	}
	handled, err := store.loadAnswers()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", answersFile, err)
	}
	journal, err := store.loadJournal()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", journalFile, err)
	}
	revocations, err := loadRevocations(cfg.OwnerKey, store)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ownerRecordFile, err)
	}
	node := &Node{
		cfg:         cfg,
		priv:        priv,
		pub:         priv.Public().(ed25519.PublicKey),
		transport:   transport,
		store:       store,
		revocations: revocations,
		clock:       clk,
		handled:     handled,
		journal:     journal,
	}
	if err := node.recoverRunning(); err != nil {
		return nil, fmt.Errorf("%s: %w", runningFile, err)
	}
	return node, nil
}

// now is the corrected time in Unix seconds: every pass and order window is checked against it.
func (n *Node) now() float64 {
	return float64(n.clock.Now().UnixNano()) / 1e9
}

const (
	reasonBadOrderID  = "bad order id"
	reasonOrderIDUsed = "order id already used by another order"
)

// handledOrder is what Handle gives back: the signed answer; the id of the order it answers ("" when the payload
// names no valid id, reason "bad order id"); whether the channel sends the answer (false for an order no owner-signed
// token comes with, E16, and for a copy that names a used id with another payload); the reply key the channel seals
// the answer to; and, for a repeat (the stored first answer), the order's issued_at.
type handledOrder struct {
	answer   string
	orderID  string
	send     bool
	reply    string
	repeat   bool
	issuedAt float64
}

// Handle checks and runs one order and returns its signed answer.
func (n *Node) Handle(msg wire.OrderMessage, path string) (handledOrder, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	peeked, ok := wire.PeekOrder(msg.Order) // unverified, for the id, the journal and the reply key only
	if !ok {
		answer := wire.Answer{V: wire.Version, Typ: "answer", Host: n.cfg.Name, Decision: "refused", Reason: reasonBadOrderID}
		signed, err := n.answerNotStored(answer, "", path)
		return handledOrder{answer: signed}, err
	}
	if previous, seen := n.handled[peeked.ID]; seen {
		if previous.orderHash != orderHash(msg.Order) {
			answer := wire.Answer{V: wire.Version, Typ: "answer", OrderID: peeked.ID, Host: n.cfg.Name, Decision: "refused", Reason: reasonOrderIDUsed}
			signed, err := n.answerNotStored(answer, peeked.Kind, path)
			return handledOrder{answer: signed, orderID: peeked.ID, reply: peeked.Reply}, err
		}
		// The caller logs the repeat: the channel may not send it again (Link.repeatRefused).
		return handledOrder{answer: previous.answer, orderID: peeked.ID, send: true, reply: previous.reply, repeat: true, issuedAt: peeked.IssuedAt}, nil
	}

	sender, order, verified, reason := n.check(msg)
	answer := wire.Answer{V: wire.Version, Typ: "answer", OrderID: peeked.ID, Host: n.cfg.Name, Sender: sender}
	if !verified {
		// Checks 1-4 refuse before the order's signature is checked: anyone who holds an owner-signed token, even an
		// expired or revoked one, can send such orders without a sender seed, so they are not stored. A later copy of
		// the same message is refused again by the same check. Without an owner-signed token the channel sends
		// nothing (E16).
		answer.Decision, answer.Reason = "refused", reason
		signed, err := n.answerNotStored(answer, peeked.Kind, path)
		return handledOrder{answer: signed, orderID: peeked.ID, send: sender != nil, reply: peeked.Reply}, err
	}
	result := refused(reason)
	if reason == "" {
		// running.json marks the order as started; a restart before the answer is written finds it.
		if err := n.store.saveRunning(runningOrder{OrderID: peeked.ID, Message: msg, Path: path}); err != nil {
			return handledOrder{}, err
		}
		result = n.execute(order)
	}
	answer.Decision, answer.Reason, answer.Output, answer.ExitCode = result.decision, result.reason, result.output, result.exitCode
	signed, err := n.commit(answer, peeked.Kind, path, peeked.Reply, orderHash(msg.Order))
	return handledOrder{answer: signed, orderID: peeked.ID, send: true, reply: peeked.Reply}, err
}

// answerNotStored signs the answer to an order refused before its signature checked and only logs it: such an order
// never runs, and keeping its answer or a journal entry would let anyone who reaches the device fill its disk. A copy
// of it under the same id later is checked again.
func (n *Node) answerNotStored(answer wire.Answer, kind, path string) (string, error) {
	signed, err := wire.Sign(n.priv, answer)
	if err != nil {
		return "", err
	}
	log.Printf("order %q %q from %s via %s: %s %s; not stored", answer.OrderID, kind, senderName(answer.Sender), path, answer.Decision, answer.Reason)
	return signed, nil
}

func logRepeat(orderID string) {
	log.Printf("order %q: a repeat, the first answer is sent again", orderID)
}

func senderName(sender *string) string {
	if sender == nil {
		return "an unchecked sender"
	}
	return *sender
}

// commit signs the answer and writes it to disk (answer, then journal, then running.json removal) before
// anything is sent. It needs n.mu or startup.
func (n *Node) commit(answer wire.Answer, kind, path, reply, hash string) (string, error) {
	signed, err := wire.Sign(n.priv, answer)
	if err != nil {
		return "", err
	}
	entry := JournalEntry{At: n.now(), OrderID: answer.OrderID, Sender: answer.Sender, Kind: kind, Decision: answer.Decision, Reason: answer.Reason, Path: path}
	if err := n.store.appendLine(answersFile, answerRecord{OrderID: answer.OrderID, Answer: signed, Reply: reply, OrderHash: hash}); err != nil {
		return "", err
	}
	n.handled[answer.OrderID] = storedAnswer{answer: signed, reply: reply, orderHash: hash}
	if err := n.store.appendLine(journalFile, entry); err != nil {
		return "", err
	}
	if err := n.store.removeFile(runningFile); err != nil {
		return "", err
	}
	n.addJournal(entry)
	// The id and the kind may come from an unchecked payload: %q keeps a newline in them from forging a log line.
	log.Printf("order %q %q from %s via %s: %s %s", answer.OrderID, kind, senderName(answer.Sender), path, answer.Decision, answer.Reason)
	return signed, nil
}

// recoverRunning: a leftover running.json means a restart cut that order. It is answered "interrupted", journaled
// and never run again; the sender's next copy of the order gets that answer as a repeat.
func (n *Node) recoverRunning() error {
	run, found, err := n.store.loadRunning()
	if err != nil || !found {
		return err
	}
	if _, answered := n.handled[run.OrderID]; answered {
		return n.store.removeFile(runningFile) // the answer was written, only the cleanup was missing
	}
	var sender *string
	var token wire.Token
	if wire.Open(n.cfg.OwnerKey, run.Message.Token, &token) == nil {
		sender = &token.Sub
	}
	peeked, ok := wire.PeekOrder(run.Message.Order)
	if !ok {
		// Only an order a node before this check let through (no reply key) can be here: it has no key to answer to.
		log.Printf("order %q was running when the node stopped, and its payload has no valid id, kind and reply key: the answer is kept, never sent", run.OrderID)
	}
	answer := wire.Answer{V: wire.Version, Typ: "answer", OrderID: run.OrderID, Host: n.cfg.Name, Decision: "interrupted", Reason: "node restarted while running", Sender: sender}
	_, err = n.commit(answer, peeked.Kind, run.Path, peeked.Reply, orderHash(run.Message.Order))
	return err
}

// check runs the contract checks in order and returns the first failure as the reason ("" = all passed). sender is
// the token's sub when the token signature checked, else nil; verified reports that the order's signature checked
// (checks 1-4 passed).
func (n *Node) check(msg wire.OrderMessage) (sender *string, order wire.Order, verified bool, reason string) {
	now := n.now()

	var token wire.Token
	if err := wire.Open(n.cfg.OwnerKey, msg.Token, &token); err != nil || token.V != wire.Version || token.Typ != "token" {
		return nil, order, false, "bad token signature"
	}
	sender = &token.Sub
	if token.Exp <= now {
		return sender, order, false, "token expired"
	}
	if n.revocations.Has(token.Jti) {
		return sender, order, false, "token revoked"
	}
	senderKey, err := wire.PublicKey(token.SenderKey)
	if err != nil || wire.Open(senderKey, msg.Order, &order) != nil || order.V != wire.Version || order.Typ != "order" {
		return sender, order, false, "bad order signature"
	}
	if order.Host != n.cfg.Name {
		return sender, order, true, "wrong host"
	}
	if !n.namedIn(token.Hosts) {
		return sender, order, true, "host not in token"
	}
	if !slices.Contains(token.Kinds, order.Kind) {
		return sender, order, true, "kind not in token"
	}
	if !n.cfg.AllowedKinds[order.Kind] || !wire.Kinds[order.Kind] {
		return sender, order, true, "kind not allowed on this host"
	}
	if order.IssuedAt < now-maxOrderAgeS {
		return sender, order, true, "order too old"
	}
	if order.IssuedAt > now+maxOrderFutureS {
		return sender, order, true, "order from the future"
	}
	return sender, order, true, ""
}

// namedIn: the token lists this node by its own name and its own key; an entry with this name and another key names
// another device.
func (n *Node) namedIn(hosts []wire.HostEntry) bool {
	own := wire.B64(n.pub)
	for _, host := range hosts {
		if host.Name == n.cfg.Name && host.Key == own {
			return true
		}
	}
	return false
}

// execute runs an order that passed all checks; arguments of the wrong shape are refused with "bad args".
func (n *Node) execute(order wire.Order) outcome {
	n.runs++
	switch order.Kind {
	case "echo":
		var text string
		if err := json.Unmarshal(order.Args["text"], &text); err != nil {
			return refused("bad args")
		}
		return accepted(text)
	case "sleep":
		// The number is printed exactly as it came in: 3 -> "slept 3s", 0.5 -> "slept 0.5s".
		literal := strings.TrimSpace(string(order.Args["seconds"]))
		seconds, err := strconv.ParseFloat(literal, 64)
		if err != nil || math.IsNaN(seconds) || seconds < 0 || seconds > maxSleepS {
			return refused("bad args")
		}
		time.Sleep(time.Duration(seconds * float64(time.Second)))
		return accepted(fmt.Sprintf("slept %ss", literal))
	case "info":
		return accepted(systemInfoText())
	case "exec":
		args, ok := parseExecArgs(order.Args)
		if !ok {
			return refused("bad args")
		}
		return runExec(args)
	}
	return refused("kind not allowed on this host")
}

func (n *Node) addJournal(entry JournalEntry) {
	n.journalMu.Lock()
	defer n.journalMu.Unlock()
	n.journal = append(n.journal, entry)
}

func (n *Node) journalCopy() []JournalEntry {
	n.journalMu.Lock()
	defer n.journalMu.Unlock()
	return append([]JournalEntry{}, n.journal...)
}
