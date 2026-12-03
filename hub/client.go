// Package hub is the client of the hub, one Supabase project: Auth, PostgREST, the function hub and Realtime.
package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	requestTimeout = 30 * time.Second
	heartbeatEvery = 25 * time.Second
	maxReplyBytes  = 8 << 20
)

// Client calls one hub. It holds no session: every call takes the caller's access token.
type Client struct {
	link      Link
	http      *http.Client
	heartbeat time.Duration
}

// New returns a client that follows no redirect, so nobody on the path can send a session or a device's password to
// another host.
func New(link Link) *Client {
	return &Client{
		link: link,
		http: &http.Client{
			Timeout:       requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		heartbeat: heartbeatEvery,
	}
}

// Error is a reply outside 2xx. Message is the hub's own sentence: the function's "error", PostgREST's "message" or
// Auth's "msg" or "error_description".
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("the hub answered %d: %s", e.Status, e.Message) }

// Status is the status of the hub's reply that err is, else 0: no reply came.
func Status(err error) int {
	var reply *Error
	if errors.As(err, &reply) {
		return reply.Status
	}
	return 0
}

// Final is a reply that the same call would get again; only no reply, a 5xx or a 429 may change on a later try.
func Final(err error) bool {
	status := Status(err)
	return status != 0 && status < 500 && status != http.StatusTooManyRequests
}

// Backoffs are the waits after the first, the second, ... failure in a row; the last repeats. Tests shorten them.
var Backoffs = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}

// Backoff is the wait after failures+1 failures in a row.
func Backoff(failures int) time.Duration {
	return Backoffs[min(failures, len(Backoffs)-1)]
}

// RPC calls a Postgres function, POST /rest/v1/rpc/<name>, with args as its JSON body (nil is {}).
func (c *Client) RPC(ctx context.Context, token, name string, args, out any) error {
	if args == nil {
		args = struct{}{}
	}
	return c.call(ctx, token, http.MethodPost, "/rest/v1/rpc/"+name, args, out)
}

// Select reads rows, GET /rest/v1/<table>?<query>, with query in PostgREST's syntax: "select=status&order_id=eq.<id>".
func (c *Client) Select(ctx context.Context, token, table, query string, out any) error {
	return c.call(ctx, token, http.MethodGet, "/rest/v1/"+table+"?"+query, nil, out)
}

// Function calls the function hub, <method> /functions/v1/hub<route>, with route as CONTRACT writes it ("/order").
// token is "" for /join, which has no session.
func (c *Client) Function(ctx context.Context, token, method, route string, body, out any) error {
	return c.call(ctx, token, method, "/functions/v1/hub"+route, body, out)
}

// call sends body as JSON unless it is nil, and decodes a 2xx reply into out unless out is nil.
func (c *Client) call(ctx context.Context, token, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.link.URL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("apikey", c.link.Key)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes+1))
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	if len(raw) > maxReplyBytes {
		return fmt.Errorf("%s %s: the reply is over %d bytes", method, path, maxReplyBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return replyError(resp.StatusCode, raw)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s %s: the reply is not the JSON expected: %w", method, path, err)
	}
	return nil
}

func replyError(status int, raw []byte) *Error {
	var reply struct {
		Msg              string `json:"msg"`
		Message          string `json:"message"`
		ErrorDescription string `json:"error_description"`
		Error            string `json:"error"`
	}
	_ = json.Unmarshal(raw, &reply) // a reply that is not JSON keeps its text below
	text := strings.ToValidUTF8(strings.TrimSpace(string(raw[:min(len(raw), 200)])), "?")
	for _, message := range []string{reply.Msg, reply.Message, reply.ErrorDescription, reply.Error, text} {
		if message != "" {
			return &Error{Status: status, Message: message}
		}
	}
	return &Error{Status: status, Message: http.StatusText(status)}
}
