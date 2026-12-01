package wire

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const Version = 3

var Kinds = map[string]bool{"echo": true, "sleep": true, "info": true, "exec": true}

type OrderMessage struct {
	Token string `json:"token"`
	Order string `json:"order"`
}

type HostEntry struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// Token is the pass: the owner signs which sender key may use which devices and kinds.
type Token struct {
	V         int         `json:"v"`
	Typ       string      `json:"typ"`
	Sub       string      `json:"sub"`
	SenderKey string      `json:"sender_key"`
	Hosts     []HostEntry `json:"hosts"`
	Kinds     []string    `json:"kinds"`
	Exp       float64     `json:"exp"`
	Jti       string      `json:"jti"`
}

type Order struct {
	V           int                        `json:"v"`
	Typ         string                     `json:"typ"`
	OrderID     string                     `json:"order_id"`
	Host        string                     `json:"host"`
	Kind        string                     `json:"kind"`
	Args        map[string]json.RawMessage `json:"args"`
	IssuedAt    float64                    `json:"issued_at"`
	ReplyX25519 string                     `json:"reply_x25519"`
}

type Answer struct {
	V        int     `json:"v"`
	Typ      string  `json:"typ"`
	OrderID  string  `json:"order_id"`
	Host     string  `json:"host"`
	Decision string  `json:"decision"`
	Reason   string  `json:"reason"`
	Sender   *string `json:"sender"`
	Output   string  `json:"output"`
	ExitCode *int    `json:"exit_code"` // null except for an accepted exec
}

// Invite is what `join` installs. Its signature by the owner key it carries catches an incomplete or edited copy,
// not who made it; InviteSeed stays secret until the owner enrolls the device.
type Invite struct {
	V          int      `json:"v"`
	Typ        string   `json:"typ"`
	Name       string   `json:"name"`
	OwnerKey   string   `json:"owner_key"`
	InviteSeed string   `json:"invite_seed"`
	Gateways   []string `json:"gateways"`
	Relays     []string `json:"relays"`
	Kinds      []string `json:"kinds"`
	Exp        float64  `json:"exp"`
}

// OpenInvite checks everything in the invite but its expiry, which join checks against the corrected time.
func OpenInvite(blob string) (Invite, error) {
	var unchecked Invite
	if err := Peek(blob, &unchecked); err != nil {
		return unchecked, errors.New("the invite does not parse; copy it again in full")
	}
	ownerKey, err := PublicKey(unchecked.OwnerKey)
	if err != nil {
		return unchecked, errors.New("the invite's owner_key is not b64 of 32 bytes")
	}
	var invite Invite
	if Open(ownerKey, blob, &invite) != nil {
		return invite, errors.New("the invite's signature does not check against its owner_key; copy it again in full")
	}
	if invite.V != Version || invite.Typ != "invite" {
		return invite, errors.New("this blob is not an invite of contract v3")
	}
	if !NamePattern.MatchString(invite.Name) {
		return invite, fmt.Errorf("the invite's name %q is not 1-64 letters, digits, - or _", invite.Name)
	}
	if _, err := Seed(invite.InviteSeed); err != nil {
		return invite, errors.New("the invite's invite_seed is not b64 of 32 bytes")
	}
	if err := CheckURLs("the invite's gateways", invite.Gateways, "http://", "https://"); err != nil {
		return invite, err
	}
	if err := CheckURLs("the invite's relays", invite.Relays, "ws://", "wss://"); err != nil {
		return invite, err
	}
	if err := CheckKinds(invite.Kinds); err != nil {
		return invite, fmt.Errorf("the invite: %w", err)
	}
	return invite, nil
}

// CheckURLs refuses a comma or whitespace in a URL: node.env lists are comma-separated.
func CheckURLs(what string, urls []string, schemes ...string) error {
	if len(urls) == 0 {
		return fmt.Errorf("%s names no URL", what)
	}
	for _, url := range urls {
		known := false
		for _, scheme := range schemes {
			known = known || (strings.HasPrefix(url, scheme) && len(url) > len(scheme))
		}
		if !known || strings.ContainsAny(url, ",'\"") || strings.ContainsFunc(url, unicode.IsSpace) {
			return fmt.Errorf("%s: %q is not a %s URL", what, url, strings.Join(schemes, " or "))
		}
	}
	return nil
}

func CheckKinds(kinds []string) error {
	if len(kinds) == 0 {
		return errors.New("no kind allowed")
	}
	for _, kind := range kinds {
		if !Kinds[kind] {
			return fmt.Errorf("the unknown kind %q", kind)
		}
	}
	return nil
}

func CommaList(text string) []string {
	var items []string
	for _, item := range strings.Split(text, ",") {
		if item = strings.TrimRight(strings.TrimSpace(item), "/"); item != "" {
			items = append(items, item)
		}
	}
	return items
}
