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
	maxSleepS       = 3600 // the contract sets none; a typo must not block the node for days

	answersPrunedEvery = 10 * time.Minute
	// journalKept bounds the journal held for GET /journal, its only reader; journal.jsonl keeps every entry.
	journalKept = 1000
)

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

// Only a byte-identical copy gets the stored answer: an order id alone (the journal names them) must not read it.
type storedAnswer struct {
	answer    string
	reply     string
	orderHash string
	issuedAt  *float64      // the order's issued_at; nil for an answer of v0.10.0
	passExp   *float64      // its pass's exp; nil for an answer of v0.10.0, or of a cut order whose pass does not open
	keptSince time.Duration // Clock.Monotonic when it was written or loaded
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

	mu      sync.Mutex
	handled map[string]storedAnswer
	runs    int

	journalMu sync.Mutex
	journal   []JournalEntry
}

func newNode(cfg Config, priv ed25519.PrivateKey, store *Store, clk *clock.Clock) (*Node, error) {
	transport, err := keys.Derive(priv.Seed())
	if err != nil {
		return nil, err
	}
	handled, err := store.loadAnswers(clk.Monotonic())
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

func (n *Node) now() float64 {
	return unixSeconds(n.clock)
}

// unixSeconds is the corrected time, the local clock's until the clock's sources first agree.
func unixSeconds(clk *clock.Clock) float64 {
	return float64(clk.Now().UnixNano()) / 1e9
}

const (
	reasonBadOrderID  = "bad order id"
	reasonOrderIDUsed = "order id already used by another order"
)

// send is false for an order no owner-signed token vouches for, and for a copy of a used id with another payload.
type handledOrder struct {
	answer    string
	orderID   string
	send      bool
	notStored bool // a refusal no later copy finds in the store: the channel limits how many it publishes
	stale     bool // the refused order was issued more than repeatAnswerFor ago
	reply     string
	repeat    bool
	issuedAt  float64
}

func (n *Node) Handle(msg wire.OrderMessage, path string) (handledOrder, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	peeked, ok := wire.PeekOrder(msg.Order) // unverified: for the id, the journal and the reply key only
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
		return handledOrder{answer: previous.answer, orderID: peeked.ID, send: true, reply: previous.reply, repeat: true, issuedAt: peeked.IssuedAt}, nil
	}

	pass, order, verified, reason := n.check(msg)
	var sender *string
	if pass != nil {
		sender = &pass.Sub
	}
	answer := wire.Answer{V: wire.Version, Typ: "answer", OrderID: peeked.ID, Host: n.cfg.Name, Sender: sender}
	// An order issued more than repeatAnswerFor ago may be a recorded copy of one whose answer pruneAnswers dropped,
	// sent again: storing its refusal would write a line for every such copy. No later copy can pass check 8.
	stale := reason != "" && n.now()-peeked.IssuedAt > repeatAnswerFor.Seconds()
	if !verified || stale {
		// No sender seed is needed to reach the refusals at checks 1-4, so they are not stored.
		answer.Decision, answer.Reason = "refused", reason
		signed, err := n.answerNotStored(answer, peeked.Kind, path)
		return handledOrder{answer: signed, orderID: peeked.ID, send: sender != nil, notStored: true, stale: stale, reply: peeked.Reply}, err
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
	signed, err := n.commit(answer, peeked.Kind, path, peeked.Reply, orderHash(msg.Order), peeked.IssuedAt, &pass.Exp)
	return handledOrder{answer: signed, orderID: peeked.ID, send: true, reply: peeked.Reply}, err
}

// Not stored: such an order never runs, and keeping it would let anyone who reaches the device fill its disk.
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

// Answer, then journal, then running.json removal, all before anything is sent. Needs n.mu or startup.
func (n *Node) commit(answer wire.Answer, kind, path, reply, hash string, issuedAt float64, passExp *float64) (string, error) {
	signed, err := wire.Sign(n.priv, answer)
	if err != nil {
		return "", err
	}
	entry := JournalEntry{At: n.now(), OrderID: answer.OrderID, Sender: answer.Sender, Kind: kind, Decision: answer.Decision, Reason: answer.Reason, Path: path}
	if err := n.store.appendLine(answersFile, answerRecord{OrderID: answer.OrderID, Answer: signed, Reply: reply, OrderHash: hash, IssuedAt: &issuedAt, PassExp: passExp}); err != nil {
		return "", err
	}
	n.handled[answer.OrderID] = storedAnswer{answer: signed, reply: reply, orderHash: hash, issuedAt: &issuedAt, passExp: passExp, keptSince: n.clock.Monotonic()}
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

// A leftover running.json means a restart cut that order: it is answered "interrupted" and never run again.
func (n *Node) recoverRunning() error {
	run, found, err := n.store.loadRunning()
	if err != nil || !found {
		return err
	}
	if _, answered := n.handled[run.OrderID]; answered {
		return n.store.removeFile(runningFile) // the answer was written, only the cleanup was missing
	}
	var sender *string
	var passExp *float64
	var token wire.Token
	if wire.Open(n.cfg.OwnerKey, run.Message.Token, &token) == nil {
		sender, passExp = &token.Sub, &token.Exp
	}
	peeked, ok := wire.PeekOrder(run.Message.Order)
	if !ok {
		log.Printf("order %q was running when the node stopped, and its payload has no valid id, kind and reply key: the answer is kept, never sent", run.OrderID)
	}
	answer := wire.Answer{V: wire.Version, Typ: "answer", OrderID: run.OrderID, Host: n.cfg.Name, Decision: "interrupted", Reason: "node restarted while running", Sender: sender}
	_, err = n.commit(answer, peeked.Kind, run.Path, peeked.Reply, orderHash(run.Message.Order), peeked.IssuedAt, passExp)
	return err
}

// pruneLoop starts once the clock's sources agree: pruneAnswers keeps the answer of an order dated ahead until the
// corrected time reaches it, and a local clock ahead would drop it early.
func (n *Node) pruneLoop() {
	n.clock.WaitSettled()
	for {
		if err := n.pruneAnswers(); err != nil {
			log.Printf("%s: cannot drop the old answers, trying again in %v: %v", answersFile, answersPrunedEvery, err)
		}
		time.Sleep(answersPrunedEvery)
	}
}

// pruneAnswers drops the answers no copy of their order needs any more, from memory and from answers.jsonl, so that
// neither grows with every order handled.
func (n *Node) pruneAnswers() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	now, steady := n.now(), n.clock.Monotonic()
	kept := map[string]storedAnswer{}
	for id, stored := range n.handled {
		if stored.needed(now, steady) {
			kept[id] = stored
		}
	}
	if len(kept) == len(n.handled) {
		return nil
	}
	if err := n.store.rewriteAnswers(kept); err != nil {
		return err
	}
	log.Printf("%s: dropped the answers of %d orders issued more than %v ago, kept %d", answersFile, len(n.handled)-len(kept), repeatAnswerFor, len(kept))
	n.handled = kept
	return nil
}

// needed is false once the answer was kept repeatAnswerFor on the steady clock, which no time source moves, and the
// corrected time is more than repeatAnswerFor past its order's issued_at or its pass's exp, whichever comes first. A
// copy of such an order cannot run: if it ran, it passed check 8 when it was handled, so it was issued at most
// maxOrderFutureS after that, and check 8 now refuses an order issued more than maxOrderAgeS ago; Handle does not
// store that refusal either. An order dated ahead was refused, and its refusal is kept until its issued_at comes, or
// until its pass expires: check 2 refuses every copy after that.
func (stored storedAnswer) needed(now float64, steady time.Duration) bool {
	if steady-stored.keptSince <= repeatAnswerFor {
		return true
	}
	if stored.issuedAt != nil {
		until := *stored.issuedAt
		if stored.passExp != nil {
			until = min(until, *stored.passExp)
		}
		return now-until <= repeatAnswerFor.Seconds()
	}
	// v0.10.0 wrote no issued_at. An order that ran was issued at most maxOrderFutureS after it was handled, which was
	// before the answer was loaded: being kept repeatAnswerFor is enough. A refusal is kept, since it is small and its
	// order may be dated ahead (Node checks 9: it must never run after the sender was told it was refused).
	var answer wire.Answer
	return wire.Peek(stored.answer, &answer) != nil || answer.Decision == "refused"
}

func (n *Node) check(msg wire.OrderMessage) (pass *wire.Token, order wire.Order, verified bool, reason string) {
	now := n.now()

	token, signed := openToken(n.cfg.OwnerKey, msg.Token)
	if !signed {
		return nil, order, false, "bad token signature"
	}
	pass = &token
	if token.Exp <= now {
		return pass, order, false, "token expired"
	}
	if n.revocations.Has(token.Jti) {
		return pass, order, false, "token revoked"
	}
	order, signedBySender := openOrderOfPass(token, msg.Order)
	if !signedBySender {
		return pass, order, false, "bad order signature"
	}
	if order.Host != n.cfg.Name {
		return pass, order, true, "wrong host"
	}
	if !n.namedIn(token.Hosts) {
		return pass, order, true, "host not in token"
	}
	if !slices.Contains(token.Kinds, order.Kind) {
		return pass, order, true, "kind not in token"
	}
	if !n.cfg.AllowedKinds[order.Kind] || !wire.Kinds[order.Kind] {
		return pass, order, true, "kind not allowed on this host"
	}
	if order.IssuedAt < now-maxOrderAgeS {
		return pass, order, true, "order too old"
	}
	if order.IssuedAt > now+maxOrderFutureS {
		return pass, order, true, "order from the future"
	}
	return pass, order, true, ""
}

// openToken is check 1: the pass is signed by the owner key and is a token of this contract. It needs no clock.
func openToken(ownerKey ed25519.PublicKey, blob string) (wire.Token, bool) {
	var token wire.Token
	if wire.Open(ownerKey, blob, &token) != nil || token.V != wire.Version || token.Typ != "token" {
		return token, false
	}
	return token, true
}

// openOrderOfPass is check 4: the order is signed by the pass's sender key and is an order of this contract. It needs
// no clock.
func openOrderOfPass(token wire.Token, blob string) (wire.Order, bool) {
	var order wire.Order
	senderKey, err := wire.PublicKey(token.SenderKey)
	if err != nil || wire.Open(senderKey, blob, &order) != nil || order.V != wire.Version || order.Typ != "order" {
		return order, false
	}
	return order, true
}

// An entry with this name and another key names another device.
func (n *Node) namedIn(hosts []wire.HostEntry) bool {
	return slices.Contains(hosts, n.self())
}

// self is this node as an entry of a token's hosts.
func (n *Node) self() wire.HostEntry {
	return wire.HostEntry{Name: n.cfg.Name, Key: wire.B64(n.pub)}
}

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
		// Printed as it came in: 3 -> "slept 3s", 0.5 -> "slept 0.5s".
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
	n.journal = appendJournal(n.journal, entry)
}

// The newest journalKept entries, oldest first.
func (n *Node) journalCopy() []JournalEntry {
	n.journalMu.Lock()
	defer n.journalMu.Unlock()
	return append([]JournalEntry{}, n.journal[max(0, len(n.journal)-journalKept):]...)
}

// appendJournal holds at most twice journalKept entries: it drops the older half only then, so that a start that reads
// a long journal.jsonl copies each entry at most once more.
func appendJournal(entries []JournalEntry, entry JournalEntry) []JournalEntry {
	entries = append(entries, entry)
	if len(entries) == 2*journalKept {
		entries = slices.Clone(entries[journalKept:])
	}
	return entries
}
