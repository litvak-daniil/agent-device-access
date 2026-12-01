package wire

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Version is the field `v` of every signed payload of contract v3; another value is refused.
const Version = 3

// The channel's event kinds (ephemeral, NIP-01: 20000 <= kind < 30000), and the size of an answer piece: a signed
// answer longer than ChunkBytes goes out in pieces of that size; an order message goes in one event (nos.lol refused
// an 82,495-byte event in the probe of 2026-11-20; a 40 KiB piece makes an event of about 55 KB).
const (
	OrderKind  = 25801
	AnswerKind = 25802
	ChunkBytes = 40 * 1024
)

// Kinds are the kinds of order a node knows (CONTRACT.md, "Kinds of command").
var Kinds = map[string]bool{"echo": true, "sleep": true, "info": true, "exec": true}

type OrderMessage struct {
	Token string `json:"token"`
	Order string `json:"order"`
}

// HostEntry names one device a token reaches: its name and its node key (b64 of the Ed25519 public key).
type HostEntry struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// Token is the pass: signed by the owner, it names the sender's key and every device and kind it may use.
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
	ExitCode *int    `json:"exit_code"` // the exit status of an accepted exec; null for every other answer
}

// Invite is what `join` installs: the device's name, the owner key, the one-time invite key the device publishes its
// enrollment record under, the gateways and relays in order, the kinds the device allows, and the expiry. It is
// signed by the owner key it carries, which catches a blob copied incompletely or edited; it does not prove who made
// it (the owner pastes it from his own machine). InviteSeed is a secret until the owner enrolls the device.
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

// CheckURLs: at least one URL, each with one of the schemes, something after it, and no comma or whitespace (the
// lists are comma-separated in node.env).
func CheckURLs(what string, urls []string, schemes ...string) error {
	if len(urls) == 0 {
		return fmt.Errorf("%s names no URL", what)
	}
	for _, url := range urls {
		known := false
		for _, scheme := range schemes {
			known = known || (strings.HasPrefix(url, scheme) && len(url) > len(scheme))
		}
		if !known || strings.ContainsAny(url, ", \t\n'\"") {
			return fmt.Errorf("%s: %q is not a %s URL", what, url, strings.Join(schemes, " or "))
		}
	}
	return nil
}

// CheckKinds: at least one kind, each known.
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

// CommaList splits a comma-separated list, trims each item and a trailing "/", and drops empty ones.
func CommaList(text string) []string {
	var items []string
	for _, item := range strings.Split(text, ",") {
		if item = strings.TrimRight(strings.TrimSpace(item), "/"); item != "" {
			items = append(items, item)
		}
	}
	return items
}
