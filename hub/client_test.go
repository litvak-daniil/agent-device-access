package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testKey = "sb_publishable_test"

// request is what the fake hub saw; it travels over a channel, so the race detector sees the hand-over.
type request struct {
	Method, Path, Query, APIKey, Authorization, ContentType, Body string
}

func fakeHub(t *testing.T, status int, reply string) (*Client, <-chan request) {
	t.Helper()
	requests := make(chan request, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests <- request{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("apikey"), r.Header.Get("Authorization"),
			r.Header.Get("Content-Type"), string(body)}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return New(Link{URL: srv.URL, Key: testKey}), requests
}

func expect(t *testing.T, requests <-chan request, want request) {
	t.Helper()
	select {
	case got := <-requests:
		if got != want {
			t.Errorf("request\n got  %+v\n want %+v", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the hub got no request")
	}
}

const tokenReply = `{"access_token":"at","token_type":"bearer","expires_in":3600,"expires_at":1800003600,
	"refresh_token":"rt","user":{"id":"u-1","email":"device-box@example.invalid","aud":"authenticated"}}`

func TestPasswordLoginAndRefresh(t *testing.T) {
	c, requests := fakeHub(t, 200, tokenReply)
	want := Session{AccessToken: "at", RefreshToken: "rt", ExpiresAt: 1800003600, UserID: "u-1", Email: "device-box@example.invalid"}
	session, err := c.PasswordLogin(context.Background(), "device-box@example.invalid", "pw")
	if err != nil || session != want {
		t.Fatalf("%+v %v", session, err)
	}
	expect(t, requests, request{"POST", "/auth/v1/token", "grant_type=password", testKey, "", "application/json",
		`{"email":"device-box@example.invalid","password":"pw"}`})
	session, err = c.Refresh(context.Background(), "rt-0")
	if err != nil || session != want {
		t.Fatalf("%+v %v", session, err)
	}
	expect(t, requests, request{"POST", "/auth/v1/token", "grant_type=refresh_token", testKey, "", "application/json",
		`{"refresh_token":"rt-0"}`})
}

func TestSessionKeepsItsFields(t *testing.T) {
	raw, err := json.Marshal(Session{AccessToken: "a", RefreshToken: "r", ExpiresAt: 5, UserID: "u", Email: "e"})
	if want := `{"access_token":"a","refresh_token":"r","expires_at":5,"user_id":"u","email":"e"}`; err != nil || string(raw) != want {
		t.Fatalf("%s %v; want %s", raw, err, want)
	}
	for _, partial := range []string{
		`{"refresh_token":"r","expires_at":5,"user":{"id":"u"}}`,
		`{"access_token":"a","expires_at":5,"user":{"id":"u"}}`,
		`{"access_token":"a","refresh_token":"r","user":{"id":"u"}}`,
		`{"access_token":"a","refresh_token":"r","expires_at":5}`,
		`not json`,
	} {
		if _, err := DecodeSession([]byte(partial)); err == nil {
			t.Errorf("%s was taken as a session", partial)
		}
	}
}

func TestRPCSelectAndFunctionSendTheKeyAndTheToken(t *testing.T) {
	ctx := context.Background()
	c, requests := fakeHub(t, 200, `{"now":1800000000.5,"orders":[{"order_id":"o","signed":"s"}]}`)
	var taken struct {
		Now    float64 `json:"now"`
		Orders []struct {
			OrderID string `json:"order_id"`
			Signed  string `json:"signed"`
		} `json:"orders"`
	}
	if err := c.RPC(ctx, "tok", "node_take", map[string]string{"p_version": "v4.0.0"}, &taken); err != nil ||
		taken.Now != 1800000000.5 || len(taken.Orders) != 1 || taken.Orders[0].Signed != "s" {
		t.Fatalf("%+v %v", taken, err)
	}
	expect(t, requests, request{"POST", "/rest/v1/rpc/node_take", "", testKey, "Bearer tok", "application/json", `{"p_version":"v4.0.0"}`})

	if err := c.RPC(ctx, "tok", "order_ring", nil, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, requests, request{"POST", "/rest/v1/rpc/order_ring", "", testKey, "Bearer tok", "application/json", `{}`})

	if err := c.Select(ctx, "tok", "hub_orders", "select=status&order_id=eq.o", nil); err != nil {
		t.Fatal(err)
	}
	expect(t, requests, request{"GET", "/rest/v1/hub_orders", "select=status&order_id=eq.o", testKey, "Bearer tok", "", ""})

	if err := c.Function(ctx, "tok", http.MethodPost, "/devices/add", map[string]string{"name": "box"}, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, requests, request{"POST", "/functions/v1/hub/devices/add", "", testKey, "Bearer tok", "application/json", `{"name":"box"}`})

	if err := c.Function(ctx, "tok", http.MethodGet, "/me", nil, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, requests, request{"GET", "/functions/v1/hub/me", "", testKey, "Bearer tok", "", ""})

	if err := c.Function(ctx, "", http.MethodPost, "/join", map[string]string{"token": "t"}, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, requests, request{"POST", "/functions/v1/hub/join", "", testKey, "", "application/json", `{"token":"t"}`})

	if err := c.Auth(ctx, "tok", http.MethodPost, "/factors", map[string]string{"factor_type": "totp"}, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, requests, request{"POST", "/auth/v1/factors", "", testKey, "Bearer tok", "application/json", `{"factor_type":"totp"}`})
}

func TestAReplyOutside2xxIsAnErrorWithStatusAndMessage(t *testing.T) {
	for _, c := range []struct {
		status int
		reply  string
		want   string
	}{
		{403, `{"error":"no rule of yours names the device box"}`, "no rule of yours names the device box"},
		{400, `{"code":"P0001","details":null,"hint":null,"message":"not a device"}`, "not a device"},
		{400, `{"code":400,"error_code":"invalid_credentials","msg":"Invalid login credentials"}`, "Invalid login credentials"},
		{400, `{"error":"invalid_grant","error_description":"Invalid Refresh Token"}`, "Invalid Refresh Token"},
		{502, "upstream down\n", "upstream down"},
		{500, "", "Internal Server Error"},
	} {
		client, _ := fakeHub(t, c.status, c.reply)
		err := client.Function(context.Background(), "tok", http.MethodPost, "/order", map[string]string{}, nil)
		var hubErr *Error
		if !errors.As(err, &hubErr) || hubErr.Status != c.status || hubErr.Message != c.want {
			t.Errorf("%d %s: %#v; want %d %q", c.status, c.reply, err, c.status, c.want)
		}
	}
}

func TestOnlyNoReplyA5xxOrA429IsWorthTryingAgain(t *testing.T) {
	for err, final := range map[error]bool{
		errors.New("connection refused"): false, &Error{Status: 503}: false, &Error{Status: 429}: false,
		&Error{Status: 400}: true, &Error{Status: 401}: true, fmt.Errorf("node_take: %w", &Error{Status: 403}): true,
	} {
		if Final(err) != final {
			t.Errorf("Final(%v) = %v", err, !final)
		}
	}
}

func TestRepliesThatCannotBeReadAreErrors(t *testing.T) {
	client, _ := fakeHub(t, 200, "not json")
	var out map[string]any
	if err := client.Function(context.Background(), "tok", http.MethodGet, "/me", nil, &out); err == nil {
		t.Error("a reply that is not JSON was decoded")
	}
	client, _ = fakeHub(t, 200, `"`+strings.Repeat("x", maxReplyBytes)+`"`)
	if err := client.Function(context.Background(), "tok", http.MethodGet, "/me", nil, nil); err == nil || !strings.Contains(err.Error(), "over") {
		t.Errorf("a reply over the limit: %v", err)
	}
}

func TestACallThatHangsTimesOut(t *testing.T) {
	if New(Link{}).http.Timeout != requestTimeout || requestTimeout == 0 {
		t.Fatal("the client has no timeout")
	}
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	c := New(Link{URL: srv.URL, Key: testKey})
	c.http.Timeout = 50 * time.Millisecond
	start := time.Now()
	if err := c.RPC(context.Background(), "tok", "node_take", nil, nil); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %s", err, time.Since(start))
	}
}

func TestTheClientFollowsNoRedirect(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var reached atomic.Int64
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached.Add(1)
			_, _ = io.WriteString(w, tokenReply)
		}))
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+r.URL.RequestURI(), status)
		}))
		c := New(Link{URL: redirector.URL, Key: testKey})
		ctx := context.Background()
		calls := map[string]error{
			"function": c.Function(ctx, "tok", http.MethodPost, "/order", map[string]string{}, nil),
			"rpc":      c.RPC(ctx, "tok", "node_take", nil, nil),
			"select":   c.Select(ctx, "tok", "hub_orders", "select=*", nil),
		}
		_, calls["login"] = c.PasswordLogin(ctx, "device-box@example.invalid", "pw")
		for name, err := range calls {
			var hubErr *Error
			if !errors.As(err, &hubErr) || hubErr.Status != status {
				t.Errorf("%d %s: %v; want the redirect itself as an error", status, name, err)
			}
		}
		if ch, err := c.Listen(ctx, "tok", Binding{Event: "*", Schema: "public", Table: "hub_orders"}); err == nil {
			ch.Close()
			t.Errorf("%d: realtime followed the redirect", status)
		}
		if n := reached.Load(); n != 0 {
			t.Errorf("%d: the redirect target was called %d times", status, n)
		}
		redirector.Close()
		target.Close()
	}
}
