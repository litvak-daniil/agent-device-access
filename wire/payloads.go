package wire

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

const Version = 4

// Kinds are the kinds of command, in the contract's order.
var Kinds = []string{"echo", "sleep", "info", "exec"}

// NamePattern is a device's or a member's name.
var NamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// IDPattern is an order id.
var IDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// publishableKey is sb_publishable_..., or a legacy anon JWT with its dots.
var publishableKey = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// inviteSlack is how far past its exp an invite is still taken, against the device's own clock.
const inviteSlack = 300

// Order is signed by the owner key; the function makes it.
type Order struct {
	V        int                        `json:"v"`
	Typ      string                     `json:"typ"`
	OrderID  string                     `json:"order_id"`
	Sub      string                     `json:"sub"`
	Host     string                     `json:"host"`
	HostKey  string                     `json:"host_key"`
	Kind     string                     `json:"kind"`
	Args     map[string]json.RawMessage `json:"args"`
	IssuedAt float64                    `json:"issued_at"`
	Exp      float64                    `json:"exp"`
}

// MaxAnswerBytes is the most node_answer takes of a signed answer.
const MaxAnswerBytes = 256 << 10

// Answer is signed by the node key.
type Answer struct {
	V        int     `json:"v"`
	Typ      string  `json:"typ"`
	OrderID  string  `json:"order_id"`
	Host     string  `json:"host"`
	Decision string  `json:"decision"`
	Reason   string  `json:"reason"`
	Sender   *string `json:"sender"` // null when the order's signature did not check
	Output   string  `json:"output"`
	ExitCode *int    `json:"exit_code"` // null except for an accepted exec
}

// Invite is what join installs. Its signature by the owner key it carries catches an incomplete or edited copy, not
// who made it; Token stays secret until the device joins.
type Invite struct {
	V        int      `json:"v"`
	Typ      string   `json:"typ"`
	Name     string   `json:"name"`
	OwnerKey string   `json:"owner_key"`
	Hub      string   `json:"hub"`
	HubKey   string   `json:"hub_key"`
	Token    string   `json:"token"`
	Kinds    []string `json:"kinds"`
	Exp      float64  `json:"exp"`
}

// OpenOrder checks the owner's signature, v and typ.
func OpenOrder(owner ed25519.PublicKey, blob string) (Order, error) {
	var order Order
	if err := Open(owner, blob, &order); err != nil {
		return Order{}, err
	}
	if order.V != Version || order.Typ != "order" {
		return Order{}, fmt.Errorf("not an order of contract v%d", Version)
	}
	return order, nil
}

// OpenAnswer checks the node's signature, v and typ; the caller checks order_id and host against its order.
func OpenAnswer(node ed25519.PublicKey, blob string) (Answer, error) {
	var answer Answer
	if err := Open(node, blob, &answer); err != nil {
		return Answer{}, err
	}
	if answer.V != Version || answer.Typ != "answer" {
		return Answer{}, fmt.Errorf("not an answer of contract v%d", Version)
	}
	return answer, nil
}

// OpenInvite makes join's checks: the signature by the owner_key it carries, the name, the hub, the kinds, and exp
// against now, the device's clock, with inviteSlack seconds of slack.
func OpenInvite(blob string, now time.Time) (Invite, error) {
	var unchecked Invite
	if err := Peek(blob, &unchecked); err != nil {
		return Invite{}, errors.New("the invite does not parse; copy it again in full")
	}
	ownerKey, err := PublicKey(unchecked.OwnerKey)
	if err != nil {
		return Invite{}, errors.New("the invite's owner_key is not b64 of 32 bytes")
	}
	var invite Invite
	if Open(ownerKey, blob, &invite) != nil {
		return Invite{}, errors.New("the invite's signature does not check against its owner_key; copy it again in full")
	}
	if invite.V != Version || invite.Typ != "invite" {
		return Invite{}, fmt.Errorf("this blob is not an invite of contract v%d", Version)
	}
	if !NamePattern.MatchString(invite.Name) {
		return Invite{}, fmt.Errorf("the invite's name %q is not 1-64 letters, digits, - or _", invite.Name)
	}
	if err := CheckHub(invite.Hub, invite.HubKey); err != nil {
		return Invite{}, fmt.Errorf("the invite: %w", err)
	}
	if err := CheckKinds(invite.Kinds); err != nil {
		return Invite{}, fmt.Errorf("the invite: %w", err)
	}
	if invite.Exp+inviteSlack <= float64(now.Unix()) {
		return Invite{}, fmt.Errorf("the invite expired at %s; ask the owner for a new one",
			time.Unix(int64(invite.Exp), 0).UTC().Format(time.RFC3339))
	}
	return invite, nil
}

// CheckHub checks a hub's URL and publishable key. The URL is https://<host> without a path, query, fragment, comma or
// whitespace; a local stack is http://127.0.0.1:<port> or http://localhost:<port>.
func CheckHub(hubURL, key string) error {
	u, err := url.Parse(hubURL)
	plain := err == nil && u.User == nil && u.Opaque == "" && u.Path == "" && u.Hostname() != "" &&
		!strings.ContainsAny(hubURL, "?#,") && !strings.ContainsFunc(hubURL, unicode.IsSpace)
	local := plain && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") && u.Port() != ""
	if !(plain && u.Scheme == "https") && !local {
		return fmt.Errorf("the hub URL %q is not https://<ref>.supabase.co without a path "+
			"(http://127.0.0.1:<port> or http://localhost:<port> for a local stack)", hubURL)
	}
	if !publishableKey.MatchString(key) {
		return fmt.Errorf("the hub key %q is not a publishable key", key)
	}
	return nil
}

func CheckKinds(kinds []string) error {
	if len(kinds) == 0 {
		return errors.New("no kind allowed")
	}
	for _, kind := range kinds {
		if !slices.Contains(Kinds, kind) {
			return fmt.Errorf("the unknown kind %q", kind)
		}
	}
	return nil
}
