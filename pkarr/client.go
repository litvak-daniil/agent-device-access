package pkarr

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// httpTimeout: a PUT took up to 24 s at relay.pkarr.org in the probe of 2026-11-20.
const httpTimeout = 45 * time.Second

// HTTPClient is the HTTP client of the CLI's and the node's calls to a gateway: it follows no redirect
// (wire.NoRedirectHTTP, CONTRACT.md E26).
func HTTPClient() *http.Client { return wire.NoRedirectHTTP(httpTimeout) }

// Client writes to every gateway and reads from every gateway; the newest verified packet wins. A gateway is
// trusted for nothing: a 2xx does not mean "stored as newest" (one answered 204 to an older write in the probe of
// 2026-11-20), so readers check signatures and timestamps themselves.
type Client struct {
	Gateways []string
	HTTP     *http.Client
	// Observe gets the gateway and the Date header of its answer, when the answer arrives (the node's clock).
	Observe func(source, date string)
}

// Result is one gateway's answer to one call.
type Result struct {
	Gateway string
	Status  int
	Err     error
	Detail  string // the gateway's text for a refusal, or why a served packet was not taken
}

func (r Result) String() string {
	if r.Err != nil {
		return fmt.Sprintf("%s: %v", r.Gateway, r.Err)
	}
	if r.Detail != "" {
		return fmt.Sprintf("%s: %d %s", r.Gateway, r.Status, r.Detail)
	}
	return fmt.Sprintf("%s: %d", r.Gateway, r.Status)
}

// OK is a 2xx answer.
func (r Result) OK() bool { return r.Err == nil && r.Status/100 == 2 }

// AnyOK: some gateway gave a 2xx answer, so a write through every gateway reached at least one.
func AnyOK(results []Result) bool {
	for _, result := range results {
		if result.OK() {
			return true
		}
	}
	return false
}

// ResultsText is every gateway's answer in one line, as the CLI's errors and the node's log lines show them.
func ResultsText(results []Result) string {
	parts := make([]string, len(results))
	for i, result := range results {
		parts[i] = result.String()
	}
	return strings.Join(parts, "; ")
}

func KeyURL(gateway string, key ed25519.PublicKey) string {
	return strings.TrimRight(gateway, "/") + "/" + ZEncode(key)
}

// PutAll writes the packet through every gateway at once.
func (c *Client) PutAll(ctx context.Context, key ed25519.PublicKey, packet Packet) []Result {
	return c.each(func(gateway string) Result {
		status, body, err := c.do(ctx, gateway, http.MethodPut, KeyURL(gateway, key), packet.Payload())
		result := Result{Gateway: gateway, Status: status, Err: err}
		if err == nil && status/100 != 2 {
			result.Detail = shortText(body)
		}
		return result
	})
}

// GetNewest reads the key from every gateway at once and returns the packet with the highest timestamp among those
// whose signature checks, or nil when no gateway served a valid one.
func (c *Client) GetNewest(ctx context.Context, key ed25519.PublicKey) (*Packet, []Result) {
	var mu sync.Mutex
	var newest *Packet
	results := c.each(func(gateway string) Result {
		status, body, err := c.do(ctx, gateway, http.MethodGet, KeyURL(gateway, key), nil)
		result := Result{Gateway: gateway, Status: status, Err: err}
		if err != nil || status != http.StatusOK {
			return result
		}
		packet, openErr := Open(key, body)
		if openErr != nil {
			result.Detail = "not taken: " + openErr.Error()
			return result
		}
		result.Detail = fmt.Sprintf("timestamp %d", packet.Timestamp)
		mu.Lock()
		defer mu.Unlock()
		if newest == nil || packet.Timestamp > newest.Timestamp {
			newest = &packet
		}
		return result
	})
	return newest, results
}

// Ping asks every gateway for its root page, only for the Date header of the answer (the node's clock at start).
func (c *Client) Ping(ctx context.Context) []Result {
	return c.each(func(gateway string) Result {
		status, _, err := c.do(ctx, gateway, http.MethodGet, strings.TrimRight(gateway, "/")+"/", nil)
		return Result{Gateway: gateway, Status: status, Err: err}
	})
}

func (c *Client) each(call func(gateway string) Result) []Result {
	results := make([]Result, len(c.Gateways))
	var wg sync.WaitGroup
	for i, gateway := range c.Gateways {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = call(gateway)
		}()
	}
	wg.Wait()
	return results
}

func (c *Client) do(ctx context.Context, gateway, method, url string, body []byte) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return 0, nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if c.Observe != nil {
		c.Observe(gateway, resp.Header.Get("Date"))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxPayloadBytes+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

func shortText(body []byte) string {
	if !utf8.Valid(body) {
		return fmt.Sprintf("(%d bytes)", len(body))
	}
	text := strings.TrimSpace(string(body))
	if len(text) > 200 {
		text = text[:200] + "..."
	}
	return text
}
