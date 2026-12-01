package pkarr

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// BEP44, "Test Vectors", test 1 (mutable): the signed buffer and its signature.
func TestSignableMatchesTheBEP44Vector(t *testing.T) {
	buf := signable(1, []byte("Hello World!"))
	if string(buf) != "3:seqi1e1:v12:Hello World!" {
		t.Fatalf("signable = %q", buf)
	}
	pub, _ := hex.DecodeString("77ff84905a91936367c01360803104f92432fcd904a43511876df5cdf3e7e548")
	sig, _ := hex.DecodeString("305ac8aeb6c9c151fa120f120ea2cfb923564e11552d06a5d856091e5e853cff" +
		"1260d3f39e4999684aa92eb73ffd136e6f4f3ecbfda0ce53a1608ecd7ae21f01")
	if !ed25519.Verify(pub, buf, sig) {
		t.Fatal("the BEP44 vector signature does not verify over our signed buffer")
	}
}

// A packet signed by Pkarr's Rust implementation (the README key, read from relay.pkarr.org on 2026-11-20).
func TestARustSignedPacketOpens(t *testing.T) {
	const readmeKey = "o4dksfbqk85ogzdb5osziw6befigbuxmuxkuxq8434q89uj56uyy"
	body, err := os.ReadFile("testdata/pkarr-readme-key.payload")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ZDecodeKey(readmeKey)
	if err != nil || ZEncode(key) != readmeKey {
		t.Fatalf("z-base-32 round trip: %v", err)
	}
	packet, err := Open(key, body)
	if err != nil {
		t.Fatal(err)
	}
	records, err := parseTXT(packet.V)
	if err != nil || len(records) != 1 || records[0].name != readmeKey || records[0].strings[0] != "nuh.dev" {
		t.Fatalf("records = %+v %v", records, err)
	}
	tampered := bytes.Clone(body)
	tampered[len(tampered)-1] ^= 1
	if _, err := Open(key, tampered); err == nil {
		t.Fatal("a changed byte still verifies")
	}
}

func TestARecordRoundTripsAndTheLimitHolds(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, err := BuildRecord(pub, []string{"v=dap/3", "relay=wss://a", "relay=wss://b", "x=a=b"})
	if err != nil {
		t.Fatal(err)
	}
	packet, err := Sign(priv, 42, v)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open(pub, packet.Payload())
	if err != nil || opened.Timestamp != 42 {
		t.Fatalf("open: %v ts %d", err, opened.Timestamp)
	}
	fields, err := RecordFields(pub, opened.V)
	if err != nil || fields["v"][0] != "dap/3" || strings.Join(fields["relay"], " ") != "wss://a wss://b" || fields["x"][0] != "a=b" {
		t.Fatalf("fields %v %v", fields, err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if others, _ := RecordFields(other, opened.V); len(others) != 0 {
		t.Fatalf("entries under another key's name were read: %v", others)
	}
	var many []string
	for range 40 {
		many = append(many, "revoked="+strings.Repeat("a", 30))
	}
	if _, err := BuildRecord(pub, many); err == nil || !strings.Contains(err.Error(), "over the 1000-byte limit") {
		t.Fatalf("a record over 1000 bytes: %v", err)
	}
	if _, err := BuildRecord(pub, []string{strings.Repeat("a", 256)}); err == nil {
		t.Fatal("a 256-byte entry was taken")
	}
}

// fakeGateway keeps the newest payload per path, answers 409 to an older one, and can serve a payload of its choice.
type fakeGateway struct {
	mu     sync.Mutex
	held   map[string][]byte
	serve  []byte // when set, every GET gets this
	server *httptest.Server
}

func newFakeGateway(t *testing.T, date time.Time) *fakeGateway {
	g := &fakeGateway{held: map[string][]byte{}}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		w.Header().Set("Date", date.UTC().Format(http.TimeFormat))
		switch req.Method {
		case http.MethodPut:
			body := make([]byte, 2000)
			n, _ := req.Body.Read(body)
			old := g.held[req.URL.Path]
			if old != nil && bytes.Compare(old[64:72], body[64:72]) > 0 {
				w.WriteHeader(http.StatusConflict)
				return
			}
			g.held[req.URL.Path] = body[:n]
			w.WriteHeader(http.StatusNoContent)
		default:
			payload := g.held[req.URL.Path]
			if g.serve != nil {
				payload = g.serve
			}
			if payload == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(payload)
		}
	}))
	t.Cleanup(g.server.Close)
	return g
}

func TestResultsTextAndAnyOK(t *testing.T) {
	took := Result{Gateway: "https://a", Status: http.StatusNoContent}
	refused := Result{Gateway: "https://b", Status: http.StatusConflict, Detail: "newer held"}
	failed := Result{Gateway: "https://c", Err: errors.New("dial tcp: refused")}
	if got := ResultsText([]Result{took, refused, failed}); got != "https://a: 204; https://b: 409 newer held; https://c: dial tcp: refused" {
		t.Fatalf("ResultsText = %q", got)
	}
	if !AnyOK([]Result{refused, took}) || AnyOK([]Result{refused, failed}) || AnyOK(nil) {
		t.Fatal("AnyOK must be true exactly when one answer is a 2xx")
	}
}

// The gateway client stops at a redirect (CONTRACT.md E26): a 307 would send a signed packet again as a PUT body to
// whatever host the gateway names.
func TestTheGatewayClientFollowsNoRedirect(t *testing.T) {
	var reached atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		reached.Add(1)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, target.URL+req.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := BuildRecord(pub, []string{"v=dap/3"})
	packet, _ := Sign(priv, 1, v)
	client := &Client{Gateways: []string{redirector.URL}, HTTP: HTTPClient()}
	if results := client.PutAll(context.Background(), pub, packet); results[0].Status != http.StatusTemporaryRedirect || AnyOK(results) {
		t.Fatalf("a put answered 307: %v", results)
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the redirect target was called %d times", n)
	}
	if timeout := HTTPClient().Timeout; timeout != 45*time.Second {
		t.Fatalf("timeout %v, want 45s", timeout)
	}
}

func TestTheNewestVerifiedPacketWinsAndDatesAreObserved(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	date := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	stale, fresh, forger := newFakeGateway(t, date), newFakeGateway(t, date), newFakeGateway(t, date)
	var dates []string
	var datesMu sync.Mutex
	client := &Client{Gateways: []string{stale.server.URL, fresh.server.URL, forger.server.URL}, HTTP: http.DefaultClient,
		Observe: func(_, d string) { datesMu.Lock(); dates = append(dates, d); datesMu.Unlock() }}
	v, _ := BuildRecord(pub, []string{"v=dap/3"})
	older, _ := Sign(priv, 10, v)
	newer, _ := Sign(priv, 20, v)
	forged, _ := Sign(stranger, 30, v)
	stale.serve, forger.serve = older.Payload(), forged.Payload()
	ctx := context.Background()
	if results := client.PutAll(ctx, pub, newer); !results[0].OK() || !results[1].OK() {
		t.Fatalf("put: %v", results)
	}
	if results := client.PutAll(ctx, pub, older); results[1].Status != http.StatusConflict {
		t.Fatalf("an older put: %v", results)
	}
	newest, results := client.GetNewest(ctx, pub)
	if newest == nil || newest.Timestamp != 20 {
		t.Fatalf("newest %+v, results %v", newest, results)
	}
	if !strings.Contains(results[2].Detail, "not taken") {
		t.Fatalf("the forged packet: %v", results[2])
	}
	if len(dates) != 9 || dates[0] != date.Format(http.TimeFormat) {
		t.Fatalf("observed dates %v", dates)
	}
}
