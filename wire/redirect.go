package wire

import (
	"net/http"
	"time"
)

// NoRedirectHTTP is the client of every call to a gateway, a relay upgrade or the issuer. It follows no redirect, so
// nobody on the path can send a root process or the owner's session to another host. A timeout of 0 is none.
func NoRedirectHTTP(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
