package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// A member is a user the owner added with a rule (docs/design/supabase-issuer.md §3.11): the issuer's rules table is
// the list of members. The owner adds one per person from his terminal; the member signs in with Google under that
// email and gets passes by the rule without asking.

// allDevices is a rule's or a request's devices ["*"]: every device of the owner, present and future.
const allDevices = "*"

// ruleAnswer is a rule as the issuer answers it (GET /me, GET /members, POST /member-add).
type ruleAnswer struct {
	Sub           string   `json:"sub"`
	Devices       []string `json:"devices"`
	Kinds         []string `json:"kinds"`
	MaxDays       int      `json:"max_days"`
	MayAddDevices bool     `json:"may_add_devices"`
}

// covers: the rule names the device, or every device.
func (r ruleAnswer) covers(device string) bool {
	return isAllDevices(r.Devices) || slices.Contains(r.Devices, device)
}

func isAllDevices(devices []string) bool { return len(devices) == 1 && devices[0] == allDevices }

// devicesText is a rule's devices as the commands print them.
func devicesText(devices []string) string {
	if isAllDevices(devices) {
		return "all"
	}
	return strings.Join(devices, ",")
}

// line is a member as member list and member add print it.
func (r ruleAnswer) line(email string) string {
	adds := "does not add devices"
	if r.MayAddDevices {
		adds = "adds devices"
	}
	return fmt.Sprintf("%s  %s  devices %s  kinds %s  up to %d days  %s",
		withoutControls(r.Sub), withoutControls(email), withoutControls(devicesText(r.Devices)), withoutControls(strings.Join(r.Kinds, ",")), r.MaxDays, adds)
}

// registeredDevice is a device the issuer holds: its name and the node key passes name.
type registeredDevice struct {
	Name    string `json:"name"`
	NodeKey string `json:"node_key"`
}

// meAnswer is GET /me: the caller's email, whether he is the owner (ISSUER_ADMINS), his rule (nil without one), and
// the registered devices the rule covers now (every one for the owner).
type meAnswer struct {
	Email      string             `json:"email"`
	Admin      bool               `json:"admin"`
	Rule       *ruleAnswer        `json:"rule"`
	Registered []registeredDevice `json:"registered"`
}

// errNoMe: the issuer answered GET /me 404, a function deployed before the member flow (design §3.11.8).
var errNoMe = errors.New("the issuer has no GET /me: its function was deployed before the member flow")

func (c *issuer) me() (meAnswer, error) {
	var answer meAnswer
	status, err := c.call(http.MethodGet, "/me", nil, &answer)
	if status == http.StatusNotFound {
		return answer, fmt.Errorf("%w (%v)", errNoMe, err)
	}
	return answer, err
}

// memberLine is status's line about the caller's membership, from GET /me.
func memberLine(c *issuer) string {
	loggedIn, err := c.loggedIn()
	if err != nil {
		return "member: unknown (" + err.Error() + ")"
	}
	if !loggedIn {
		return "not logged in: run device-access login"
	}
	me, err := c.me()
	if err != nil {
		return "member: unknown (" + err.Error() + ")"
	}
	who := withoutControls(me.Email)
	owner := ""
	if me.Admin {
		owner = "; the owner (ISSUER_ADMINS)"
	}
	if me.Rule == nil {
		return fmt.Sprintf("%s is not a member: no rule (the owner adds one with device-access member add %s)%s", who, who, owner)
	}
	r := *me.Rule
	adds := ""
	if r.MayAddDevices {
		adds = "; may add devices"
	}
	return fmt.Sprintf("member %s (%s): devices %s; kinds %s; passes of up to %d days%s%s",
		withoutControls(r.Sub), who, withoutControls(devicesText(r.Devices)), withoutControls(strings.Join(r.Kinds, ",")), r.MaxDays, adds, owner)
}

// memberBody is POST /member-add.
type memberBody struct {
	Email         string   `json:"email"`
	Devices       []string `json:"devices"`
	Kinds         []string `json:"kinds"`
	MaxDays       int      `json:"max_days"`
	MayAddDevices bool     `json:"may_add_devices"`
}

// memberAdded is the answer of POST /member-add.
type memberAdded struct {
	ruleAnswer
	Email       string `json:"email"`
	UserCreated bool   `json:"user_created"`
	Rule        string `json:"rule"` // "added" or "updated"
}

// memberRemoved is the answer of POST /member-remove: the publication's fields (revokeAnswer) when a live pass was
// revoked, and the member's.
type memberRemoved struct {
	revokeAnswer
	Email       string   `json:"email"`
	RuleDeleted bool     `json:"rule_deleted"`
	Revoked     []string `json:"revoked"`
}

// runMember is the command member: add, list or remove (the owner, through the issuer).
func runMember(e *env, args []string) error {
	iss, out := e.iss, e.out
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "add":
		flags := flag.NewFlagSet("member add", flag.ContinueOnError)
		devices := flags.String("devices", "all", "")
		kinds := flags.String("kinds", "info,exec", "")
		days := flags.Int("days", 7, "")
		noAdd := flags.Bool("no-add", false, "")
		email, rest, err := positional(args[1:], flags)
		if err != nil || len(rest) > 0 {
			return errUsage
		}
		if iss == nil {
			return needIssuer("member")
		}
		body := memberBody{Email: email, Devices: wire.CommaList(*devices), Kinds: wire.CommaList(*kinds), MaxDays: *days, MayAddDevices: !*noAdd}
		if *devices == "all" {
			body.Devices = []string{allDevices}
		}
		return memberAdd(iss, body, out)
	case "list":
		if len(args) != 1 {
			return errUsage
		}
		if iss == nil {
			return needIssuer("member")
		}
		return memberList(iss, out)
	case "remove":
		if len(args) != 2 || strings.HasPrefix(args[1], "-") {
			return errUsage
		}
		if iss == nil {
			return needIssuer("member")
		}
		return memberRemove(iss, args[1], out)
	}
	return errUsage
}

func memberAdd(iss *issuer, body memberBody, out *output) error {
	if err := wire.CheckKinds(body.Kinds); err != nil {
		return err
	}
	if !isAllDevices(body.Devices) {
		for _, device := range body.Devices {
			if !wire.NamePattern.MatchString(device) {
				return fmt.Errorf("--devices: %q is not a device name (or give all)", device)
			}
		}
	}
	var answer memberAdded
	if _, err := iss.call(http.MethodPost, "/member-add", body, &answer); err != nil {
		return err
	}
	out.print(answer.line(answer.Email))
	who := withoutControls(answer.Email)
	if answer.Rule == "updated" {
		out.say("updated the rule of %s (%s); a pass granted before keeps what it names until it expires", who, withoutControls(answer.Sub))
		return nil
	}
	created := "an existing user of the project"
	if answer.UserCreated {
		created = "a new user of the project, confirmed, without a password"
	}
	out.say("added %s as %s, %s: they sign in with Google under that email. Give them the sign-in link (device-access link) and two commands: device-access login <sign-in link>, then device-access exec <device> -- uname -a",
		who, withoutControls(answer.Sub), created)
	return nil
}

func memberList(iss *issuer, out *output) error {
	var answer struct {
		Members []struct {
			ruleAnswer
			Email string `json:"email"`
		} `json:"members"`
	}
	if _, err := iss.call(http.MethodGet, "/members", nil, &answer); err != nil {
		return err
	}
	if len(answer.Members) == 0 {
		out.say("no member yet: device-access member add <email> adds one")
	}
	for _, member := range answer.Members {
		out.print(member.line(member.Email))
	}
	return nil
}

// memberRemove deletes the member's rule and revokes his live passes: 200, or 502 with the same body when the record
// was stored but not published (the issuer's error says what to run).
func memberRemove(iss *issuer, email string, out *output) error {
	status, raw, err := iss.function(http.MethodPost, "/member-remove", map[string]string{"email": email})
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusBadGateway {
		return fmt.Errorf("the issuer answered %d to POST /member-remove: %s", status, errorText(raw))
	}
	var answer memberRemoved
	if err := json.Unmarshal(raw, &answer); err != nil {
		return fmt.Errorf("the issuer's answer to POST /member-remove is not the JSON of the contract: %w", err)
	}
	for _, result := range answer.Results {
		out.print(fmt.Sprintf("%s  %s  %s", withoutControls(result.Gateway), withoutControls(fmt.Sprint(result.Status)), withoutControls(result.Detail)))
	}
	if status == http.StatusBadGateway {
		return fmt.Errorf("the issuer: %s", withoutControls(answer.Error))
	}
	who := withoutControls(email)
	switch {
	case len(answer.Revoked) > 0:
		out.say("removed %s: the rule is deleted, and their live passes are revoked (%d: %s); the issuer published owner record rev_seq %d; devices take it within 5 min",
			who, len(answer.Revoked), withoutControls(strings.Join(answer.Revoked, ",")), answer.RevSeq)
	case answer.RuleDeleted:
		out.say("removed %s: the rule is deleted; they held no live pass", who)
	default:
		return errors.New(who + " has no rule and holds no live pass: nothing changed")
	}
	return nil
}
