package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/hub"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	hubEnv      = "DEVICE_ACCESS_HUB"
	emailEnv    = "DEVICE_ACCESS_EMAIL"
	passwordEnv = "DEVICE_ACCESS_PASSWORD"
)

// The store's items are b64 of JSON: the Keychain takes only safeText.
const (
	linkAccount    = "hub-link" // the hub link login <hub link> kept, a JSON string
	sessionAccount = "session"  // a keptSession
)

// sessionItem is the store item of the session: a login from DEVICE_ACCESS_EMAIL has one of its own, so that an agent
// never replaces the session of a person on the same OS user.
func sessionItem() string {
	email := os.Getenv(emailEnv)
	if email == "" {
		return sessionAccount
	}
	sum := sha256.Sum256([]byte(strings.ToLower(email))) // an email has characters outside the store's safeText
	return sessionAccount + "-" + hex.EncodeToString(sum[:])
}

// refreshBefore: a session with less left is refreshed before it is used, and again while an order waits.
const refreshBefore = 5 * time.Minute

// keptSession is a session and the hub it came from: it is sent to no other hub.
type keptSession struct {
	Hub string `json:"hub"`
	hub.Session
}

var errNoHub = errors.New("no hub link: run device-access login <hub link> (the owner's device-access link prints it), or set " + hubEnv)

// openEnv: DEVICE_ACCESS_HUB wins over the hub link in the store.
func openEnv(out *output) (*env, error) {
	store, err := openStore()
	if err != nil {
		return nil, err
	}
	e := &env{store: store, out: out}
	text, where := os.Getenv(hubEnv), hubEnv
	if text == "" {
		var found bool
		if text, found, err = readJSON[string](store, linkAccount); err != nil || !found {
			return e, err
		}
		where = "the hub link in " + store.Where()
	}
	if e.link, err = hub.ParseLink(text); err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	return e, nil
}

// connect returns a client of the hub and a session with at least refreshBefore left: the kept one, refreshed when it
// has less; else, with DEVICE_ACCESS_EMAIL and DEVICE_ACCESS_PASSWORD set, a new login, which is kept.
func (e *env) connect() (*hub.Client, hub.Session, error) {
	if e.link.URL == "" {
		return nil, hub.Session{}, errNoHub
	}
	c := hub.New(e.link)
	email, password := os.Getenv(emailEnv), os.Getenv(passwordEnv)
	if (email == "") != (password == "") {
		return nil, hub.Session{}, fmt.Errorf("%s and %s go together: set both, or neither", emailEnv, passwordEnv)
	}
	kept, found, err := readJSON[keptSession](e.store, sessionItem())
	if err != nil {
		return nil, hub.Session{}, err
	}
	if found && kept.Hub == e.link.URL && (email == "" || strings.EqualFold(kept.Email, email)) {
		s, err := e.fresh(c, kept.Session)
		if err == nil || email == "" {
			return c, s, err
		}
	}
	if email == "" {
		return nil, hub.Session{}, fmt.Errorf("not logged in to %s: run device-access login", e.link.URL)
	}
	s, err := c.PasswordLogin(context.Background(), email, password)
	if err != nil {
		return nil, hub.Session{}, fmt.Errorf("the hub refused the login of %s with %s (%w): ask the owner for the two lines of device-access member add",
			email, passwordEnv, err)
	}
	return c, s, e.keep(s)
}

// fresh refreshes s when it has less than refreshBefore left. Auth rotates the refresh token, so the new session is
// kept before it is used.
func (e *env) fresh(c *hub.Client, s hub.Session) (hub.Session, error) {
	if time.Until(time.Unix(s.ExpiresAt, 0)) > refreshBefore {
		return s, nil
	}
	refreshed, err := c.Refresh(context.Background(), s.RefreshToken)
	if err != nil {
		return hub.Session{}, fmt.Errorf("the session ended and the hub refused its refresh (%w): run device-access login", err)
	}
	if err := e.keep(refreshed); err != nil {
		return hub.Session{}, err
	}
	if time.Until(time.Unix(refreshed.ExpiresAt, 0)) <= refreshBefore {
		return hub.Session{}, fmt.Errorf("the hub's sessions last less than the %s the CLI refreshes them before their end: set the hub's jwt_expiry above %d s",
			durationText(refreshBefore), int(refreshBefore.Seconds()))
	}
	return refreshed, nil
}

// An agent's shell logs in with its password only when it keeps no session of its own.
const agentLogsInAgain = "logs in again with " + passwordEnv

func (e *env) keep(s hub.Session) error {
	return writeJSON(e.store, sessionItem(), keptSession{Hub: e.link.URL, Session: s})
}

// function calls a route of the hub's function with the session.
func (e *env) function(method, route string, body, out any) error {
	c, s, err := e.connect()
	if err != nil {
		return err
	}
	return refused(c.Function(context.Background(), s.AccessToken, method, route, body, out))
}

// refused says what to do about a 401 or a 403; the hub's sentence names the reason.
func refused(err error) error {
	var refusal *hub.Error
	switch {
	case !errors.As(err, &refusal):
		return err
	case refusal.Status == http.StatusUnauthorized:
		if os.Getenv(emailEnv) != "" {
			return fmt.Errorf("the hub refused the session (%s): run device-access logout, and the next command %s",
				refusal.Message, agentLogsInAgain)
		}
		return fmt.Errorf("the hub refused the session (%s): run device-access login", refusal.Message)
	case refusal.Status == http.StatusForbidden:
		return fmt.Errorf("the hub refused: %s", refusal.Message)
	}
	return err
}

// readJSON reads an item writeJSON wrote; found is false when the store has none.
func readJSON[T any](store Store, account string) (value T, found bool, err error) {
	text, found, err := store.Read(account)
	if err != nil || !found {
		return value, false, err
	}
	raw, err := wire.Unb64(text)
	if err == nil {
		err = json.Unmarshal(raw, &value)
	}
	if err != nil {
		return value, false, fmt.Errorf("%s in %s is not b64 of its JSON (%v): delete it there", account, store.Where(), err)
	}
	return value, true, nil
}

func writeJSON(store Store, account string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return store.Write(account, wire.B64(raw))
}
