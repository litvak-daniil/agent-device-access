package node

import (
	"context"
	"errors"
	"log"
	"net/http"
	"path/filepath"
	"slices"
	"time"

	"github.com/litvak-daniil/agent-device-access/hub"
)

const (
	refreshBefore = 5 * time.Minute
	// Timers stop while the machine sleeps: the session's due time is read again at least this often.
	refreshCheckEvery = time.Minute
)

// loginRetry is a variable so that a test does not wait it out.
var loginRetry = 10 * time.Minute

func (n *Node) currentLogin() login {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.login
}

// signIn refreshes the stored session, or logs in with the password when there is none or the refresh fails. The new
// session is in login.json before anything uses it: the hub may have revoked the refresh token it replaces.
func (n *Node) signIn(ctx context.Context) error {
	n.signing.Lock() // the listener and the worker: one refresh token is used once
	defer n.signing.Unlock()
	current := n.currentLogin()
	var session hub.Session
	err := errors.New("no stored session")
	if current.RefreshToken != "" {
		session, err = n.hub.Refresh(ctx, current.RefreshToken)
	}
	if err != nil {
		session, err = n.hub.PasswordLogin(ctx, current.Email, current.Password)
	}
	if err != nil {
		return err
	}
	next := login{Email: current.Email, Password: current.Password, AccessToken: session.AccessToken,
		RefreshToken: session.RefreshToken, ExpiresAt: session.ExpiresAt, UserID: session.UserID}
	if err := writeJSONFile(filepath.Join(n.store.dir, loginFile), next); err != nil {
		return err
	}
	n.mu.Lock()
	n.login = next
	n.mu.Unlock()
	return nil
}

// signInUntilDone returns once the node has a new session, or when ctx ends.
func (n *Node) signInUntilDone(ctx context.Context) {
	for failures := 0; ctx.Err() == nil; {
		err := n.signIn(ctx)
		if err == nil {
			n.loginFailures.succeeded(time.Now())
			return
		}
		if refusedByHub(err) {
			log.Printf("the hub refused this device's login (removed?); trying again in %v: %v", loginRetry, err)
			sleep(ctx, loginRetry)
			continue
		}
		n.loginFailures.failed(err, time.Now())
		sleep(ctx, backoff(failures))
		failures++
	}
}

// untilRefresh is the time left before the session must be refreshed, on the hub's clock.
func (n *Node) untilRefresh() time.Duration {
	expires := time.Unix(n.currentLogin().ExpiresAt, 0)
	return expires.Add(-refreshBefore).Sub(n.clock.now())
}

// hubStatus is the status of the hub's reply that err is, else 0.
func hubStatus(err error) int {
	var hubErr *hub.Error
	if errors.As(err, &hubErr) {
		return hubErr.Status
	}
	return 0
}

// refusedByHub is a 4xx reply that trying again soon will not change; retryable lists 4xx statuses that it may.
func refusedByHub(err error, retryable ...int) bool {
	var hubErr *hub.Error
	return errors.As(err, &hubErr) && hubErr.Status >= 400 && hubErr.Status < 500 &&
		hubErr.Status != http.StatusTooManyRequests && !slices.Contains(retryable, hubErr.Status)
}
