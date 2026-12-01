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
