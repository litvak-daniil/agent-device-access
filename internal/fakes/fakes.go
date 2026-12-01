// Package fakes is a Pkarr gateway and a Nostr relay of the tests' own, in memory on the loopback. Both can be made
// to lie, since the node and the CLI must trust neither.
package fakes

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/coder/websocket"

	"github.com/litvak-daniil/agent-device-access/nostr"
	"github.com/litvak-daniil/agent-device-access/pkarr"
)

// server is an HTTP server on a fixed loopback port that can stop and start again on that port.
type server struct {
	addr    string
	handler http.Handler
	mu      sync.Mutex
	http    *http.Server
}

func newServer(handler http.Handler) *server {
	s := &server{handler: handler}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	s.addr = listener.Addr().String()
	s.serve(listener)
	return s
}

func (s *server) serve(listener net.Listener) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.http = &http.Server{Handler: s.handler}
	go func() { _ = s.http.Serve(listener) }()
}

// Stop closes the listener and every connection.
func (s *server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.http.Close()
}

// Start listens on the same port again.
func (s *server) Start() {
	for range 50 {
		if listener, err := net.Listen("tcp", s.addr); err == nil {
			s.serve(listener)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	panic("cannot listen on " + s.addr + " again")
}

// Gateway keeps the newest payload per key and answers 409 to an older one, as pkarr.pubky.app did in the probe.
type Gateway struct {
	*server
	mu          sync.Mutex
	held        map[string][]byte
	history     map[string][][]byte
	DateOffset  time.Duration
	ServeOldest bool // every GET gets the oldest payload this gateway ever took for the key
	Down        bool // every request gets 503
	PutsDown    bool // every PUT gets 503; reads are served
}

func NewGateway() *Gateway {
	g := &Gateway{held: map[string][]byte{}, history: map[string][][]byte{}}
	g.server = newServer(http.HandlerFunc(g.handle))
	return g
}

func (g *Gateway) URL() string { return "http://" + g.addr }

func (g *Gateway) Set(apply func(g *Gateway)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	apply(g)
}

// Payload is what the gateway holds under the z-base-32 name, or nil.
func (g *Gateway) Payload(name string) []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.held[name]
}

// Inject makes the gateway serve a payload it never checked (a hostile gateway).
func (g *Gateway) Inject(name string, payload []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held[name] = payload
}

// Forget empties the gateway: a restart with an empty cache, or records expired from the DHT.
func (g *Gateway) Forget() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held, g.history = map[string][]byte{}, map[string][][]byte{}
}

// Held is how many keys the gateway holds a payload for.
func (g *Gateway) Held() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var names []string
	for name := range g.held {
		names = append(names, name)
	}
	return names
}

func (g *Gateway) handle(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	w.Header().Set("Date", time.Now().Add(g.DateOffset).UTC().Format(http.TimeFormat))
	if g.Down || (g.PutsDown && r.Method == http.MethodPut) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	name := strings.Trim(r.URL.Path, "/")
	switch {
	case r.Method == http.MethodPut:
		body, _ := io.ReadAll(io.LimitReader(r.Body, pkarr.MaxPayloadBytes+1))
		w.WriteHeader(g.put(name, body))
	case name == "":
		_, _ = w.Write([]byte("fake Pkarr gateway"))
	default:
		payload := g.held[name]
		if g.ServeOldest && len(g.history[name]) > 0 {
			payload = g.history[name][0]
		}
		if payload == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(payload)
	}
}

func (g *Gateway) put(name string, body []byte) int {
	key, err := pkarr.ZDecodeKey(name)
	if err != nil || len(body) > pkarr.MaxPayloadBytes {
		return http.StatusBadRequest
	}
	packet, err := pkarr.Open(key, body)
	if err != nil {
		return http.StatusBadRequest
	}
	if old := g.held[name]; old != nil {
		held := binary.BigEndian.Uint64(old[64:72])
		if held > packet.Timestamp || (held == packet.Timestamp && !bytes.Equal(old, body)) {
			return http.StatusConflict
		}
	}
	g.held[name] = body
	g.history[name] = append(g.history[name], body)
	return http.StatusNoContent
}

// RelayMode is how a relay treats what it forwards.
type RelayMode int

const (
	Honest      RelayMode = iota
	Alter                 // change the content, keep id and signature
	Replay                // forward every event twice
	Forge                 // forward, and answer every order with an answer event signed by the relay's own key
	RateLimited           // refuse every event with NIP-01's "rate-limited:" prefix
	Silent                // forward every event, never answer OK (an overloaded or hostile relay)
	RepeatOK              // answer every event with the same OK three times (a broken or hostile relay)
)

// Relay forwards each event to the open subscriptions whose filter matches (kinds, #p, #e) and stores nothing, as
// relays do with ephemeral events. It checks no signature: the receivers must.
type Relay struct {
	*server
	mu            sync.Mutex
	subs          map[*websocket.Conn]map[string]filter
	writeMu       map[*websocket.Conn]*sync.Mutex
	lastOrder     *nostr.Event
	forger        *btcec.PrivateKey
	Mode          RelayMode
	MaxEventBytes int
	DateOffset    time.Duration
	KindsIn       map[int]int // events taken, by kind
	Forged        int
}

type filter struct {
	Kinds []int    `json:"kinds"`
	P     []string `json:"#p"`
	E     []string `json:"#e"`
}

func NewRelay() *Relay {
	forger, err := btcec.NewPrivateKey()
	if err != nil {
		panic(err)
	}
	r := &Relay{subs: map[*websocket.Conn]map[string]filter{}, writeMu: map[*websocket.Conn]*sync.Mutex{}, forger: forger, KindsIn: map[int]int{}}
	r.server = newServer(http.HandlerFunc(r.accept))
	return r
}

func (r *Relay) URL() string { return "ws://" + r.addr }

func (r *Relay) Set(apply func(r *Relay)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	apply(r)
}

// Subscribers is how many open subscriptions ask for the kind.
func (r *Relay) Subscribers(kind int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, filters := range r.subs {
		for _, f := range filters {
			for _, k := range f.Kinds {
				if k == kind {
					count++
				}
			}
		}
	}
	return count
}

// Stop also forgets every subscription.
func (r *Relay) Stop() {
	r.server.Stop()
	r.mu.Lock()
	defer r.mu.Unlock()
	for conn := range r.subs {
		_ = conn.CloseNow()
	}
	r.subs = map[*websocket.Conn]map[string]filter{}
}

// ReplayLastOrder forwards the last order event again.
func (r *Relay) ReplayLastOrder() {
	r.mu.Lock()
	last := r.lastOrder
	r.mu.Unlock()
	if last != nil {
		r.forward(*last)
	}
}

// CloseSubscriptions ends every open subscription with this id and sends NIP-01 ["CLOSED", <id>, <reason>]; the
// connections stay open.
func (r *Relay) CloseSubscriptions(id, reason string) {
	r.mu.Lock()
	var closed []*websocket.Conn
	for conn, filters := range r.subs {
		if _, open := filters[id]; open {
			delete(filters, id)
			closed = append(closed, conn)
		}
	}
	r.mu.Unlock()
	for _, conn := range closed {
		r.send(conn, []any{"CLOSED", id, reason})
	}
}

func (r *Relay) accept(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	w.Header().Set("Date", time.Now().Add(r.DateOffset).UTC().Format(http.TimeFormat))
	r.mu.Unlock()
	conn, err := websocket.Accept(w, req, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(4 << 20)
	r.mu.Lock()
	r.subs[conn], r.writeMu[conn] = map[string]filter{}, &sync.Mutex{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.subs, conn)
		delete(r.writeMu, conn)
		r.mu.Unlock()
		_ = conn.CloseNow()
	}()
	for {
		_, data, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		r.handle(conn, data)
	}
}

func (r *Relay) handle(conn *websocket.Conn, data []byte) {
	var parts []json.RawMessage
	var kind, sub string
	if json.Unmarshal(data, &parts) != nil || len(parts) < 2 || json.Unmarshal(parts[0], &kind) != nil {
		return
	}
	switch kind {
	case "REQ":
		var f filter
		if len(parts) < 3 || json.Unmarshal(parts[1], &sub) != nil || json.Unmarshal(parts[2], &f) != nil {
			return
		}
		r.mu.Lock()
		if r.subs[conn] != nil {
			r.subs[conn][sub] = f
		}
		r.mu.Unlock()
		r.send(conn, []any{"EOSE", sub})
	case "EVENT":
		var e nostr.Event
		if json.Unmarshal(parts[1], &e) != nil {
			return
		}
		r.event(conn, e, len(parts[1]))
	}
}

func (r *Relay) event(from *websocket.Conn, e nostr.Event, size int) {
	r.mu.Lock()
	mode, limit := r.Mode, r.MaxEventBytes
	r.mu.Unlock()
	if limit > 0 && size > limit {
		r.send(from, []any{"OK", e.ID, false, "invalid: event too large: " + itoa(size)})
		return
	}
	if mode == RateLimited {
		r.send(from, []any{"OK", e.ID, false, "rate-limited: you are noting too much"})
		return
	}
	answers := 1
	switch mode {
	case Silent:
		answers = 0
	case RepeatOK:
		answers = 3
	}
	for range answers {
		r.send(from, []any{"OK", e.ID, true, ""})
	}
	r.mu.Lock()
	r.KindsIn[e.Kind]++
	if e.Kind == 25801 {
		copied := e
		r.lastOrder = &copied
	}
	r.mu.Unlock()
	r.forward(e)
	if mode == Replay {
		r.forward(e)
	}
	if mode == Forge && e.Kind == 25801 {
		forged := nostr.Event{CreatedAt: e.CreatedAt, Kind: 25802, Tags: [][]string{{"p", e.PubKey}, {"e", e.ID}}, Content: "AQ" + strings.Repeat("A", 120)}
		if forged.Sign(r.forger) == nil {
			r.mu.Lock()
			r.Forged++
			r.mu.Unlock()
			r.forward(forged)
		}
	}
}

func (r *Relay) forward(e nostr.Event) {
	r.mu.Lock()
	if r.Mode == Alter && len(e.Content) > 0 {
		replacement := "B"
		if e.Content[0] == 'B' {
			replacement = "C"
		}
		e.Content = replacement + e.Content[1:]
	}
	type target struct {
		conn *websocket.Conn
		sub  string
	}
	var targets []target
	for conn, filters := range r.subs {
		for sub, f := range filters {
			if matches(f, e) {
				targets = append(targets, target{conn, sub})
			}
		}
	}
	r.mu.Unlock()
	for _, t := range targets {
		r.send(t.conn, []any{"EVENT", t.sub, e})
	}
}

func (r *Relay) send(conn *websocket.Conn, message []any) {
	frame, err := json.Marshal(message)
	if err != nil {
		return
	}
	r.mu.Lock()
	lock := r.writeMu[conn]
	r.mu.Unlock()
	if lock == nil {
		return
	}
	lock.Lock()
	defer lock.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = conn.Write(ctx, websocket.MessageText, frame)
}

func matches(f filter, e nostr.Event) bool {
	if len(f.Kinds) > 0 && !containsInt(f.Kinds, e.Kind) {
		return false
	}
	for name, wanted := range map[string][]string{"p": f.P, "e": f.E} {
		if wanted != nil && !containsString(wanted, first(e.Tag(name))) {
			return false
		}
	}
	return true
}

func containsInt(list []int, value int) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func itoa(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}
