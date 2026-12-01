package node

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// redirecting is a gateway that answers every request with a redirect to target, and target counts what reaches it:
// a host inside the device's network (a router's admin page, 169.254.169.254) that the node must never call.
func redirecting(t *testing.T, status int) (gateway string, reached *atomic.Int64) {
	t.Helper()
	reached = &atomic.Int64{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, target.URL+req.URL.Path, status)
	}))
	t.Cleanup(redirector.Close)
	return redirector.URL, reached
}

// TestTheNodeFollowsNoRedirectOfAGateway (review finding 5): the owner-record fetch, the device-record publish (a 307
// would send the signed packet again as a PUT body), join's read under a short code and check's board read all stop at
// a gateway's redirect.
func TestTheNodeFollowsNoRedirectOfAGateway(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		gateway, reached := redirecting(t, status)
		r := newRig(t)
		r.node.cfg.Gateways, r.node.cfg.Relays = []string{gateway}, []string{"wss://relay.example"}
		board, err := newBoard(r.node)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		board.fetchOwner(ctx)
		if published := board.publishOwn(ctx); published {
			t.Fatalf("%d: a redirect counted as the record taken", status)
		}
		if _, _, _, err := readInvite(ctx, "K7QM-3XRA-9TPW", []string{gateway}); err == nil || !strings.Contains(err.Error(), fmt.Sprintf(": %d", status)) {
			t.Fatalf("%d: join's read under a code: %v", status, err)
		}
		if served, detail := boardCheck(r.node.pub, []string{gateway}); served || !strings.Contains(detail, fmt.Sprintf(": %d", status)) {
			t.Fatalf("%d: check said %v: %s", status, served, detail)
		}
		if got := reached.Load(); got != 0 {
			t.Fatalf("%d: the redirect target was called %d times", status, got)
		}
	}
}

// TestJoinAndCheckFollowNoRedirectOfTheDirectPort: any local user can hold 127.0.0.1:7701 (a port above 1024) when the
// node is not on it; root's join and check ask it for /health and must not be led to another host or port. The
// redirect carries a health answer, so a client that stops at it returns at once.
func TestJoinAndCheckFollowNoRedirectOfTheDirectPort(t *testing.T) {
	health := `{"name":"box","node_key":"k","link_up":true,"relays":{}}`
	var reached atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		reached.Add(1)
		_, _ = w.Write([]byte(health))
	}))
	defer target.Close()
	holder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Location", target.URL+req.URL.Path)
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte(health))
	}))
	defer holder.Close()
	addr := strings.TrimPrefix(holder.URL, "http://")
	if _, err := readHealth(addr); err != nil {
		t.Fatalf("check's health read: %v", err)
	}
	if _, err := waitForHealth(addr, "box"); err != nil {
		t.Fatalf("join's health wait: %v", err)
	}
	if got := reached.Load(); got != 0 {
		t.Fatalf("the redirect target was called %d times", got)
	}
}

// TestAConflictTheReadCannotSettleNamesTheRead: a gateway answers the device record's PUT with 409 and fails the read
// that should say what it holds; the log says both, not only the 409.
func TestAConflictTheReadCannotSettleNamesTheRead(t *testing.T) {
	capture := captureLog(t)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPut {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer gateway.Close()
	r := newRig(t)
	r.node.cfg.Gateways, r.node.cfg.Relays = []string{gateway.URL}, []string{"wss://relay.example"}
	board, err := newBoard(r.node)
	if err != nil {
		t.Fatal(err)
	}
	if board.publishOwn(context.Background()) {
		t.Fatal("a 409 counted as the record taken")
	}
	logged := capture.text()
	if !strings.Contains(logged, ": 409") || !strings.Contains(logged, "the read of the newest record after the 409 gave") || !strings.Contains(logged, ": 500") {
		t.Fatalf("the log:\n%s", logged)
	}
}
