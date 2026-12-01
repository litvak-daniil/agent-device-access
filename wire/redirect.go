package wire

import (
	"net/http"
	"time"
)

// NoRedirectHTTP is the HTTP client of every call the node (run, join, check) and the CLI make to a gateway, a relay's
// websocket upgrade or the issuer (CONTRACT.md E26): it follows no redirect, so a gateway or a relay, whoever controls
// its DNS or TLS, a proxy on the way, or a local user who holds the direct port cannot send a root process inside the
// device's network, or the CLI with the owner's or the user's session, to another host or port (a 307 or 308 would
// also send a signed packet again as the body). A redirect answer is returned as it is: an answer like a refusal,
// which fails as a non-2xx status. A timeout of 0 is no timeout of the client's own.
func NoRedirectHTTP(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
