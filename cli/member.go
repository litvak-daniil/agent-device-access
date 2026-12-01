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

// meAnswer is GET /me: the caller's email, whether he is the owner (ISSUER_ADMINS), his rule (nil without one), the
// registered devices the rule covers now (the owner's too), every registered device for the owner only (AllDevices),
// and the jtis of his passes that are neither revoked nor expired (Live; nil from a function deployed before it).
type meAnswer struct {
	Email      string             `json:"email"`
	Admin      bool               `json:"admin"`
	Rule       *ruleAnswer        `json:"rule"`
	Registered []registeredDevice `json:"registered"`
	AllDevices []registeredDevice `json:"all_devices"`
	Live       *[]string          `json:"live"`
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

// memberAdded is the answer of POST /member-add, on 200 and, with Error, when the live passes the new rule no longer
// covers were not revoked or not published (409, 502): the publication's fields (revokeAnswer) when some were revoked.
type memberAdded struct {
	ruleAnswer
	revokeAnswer
	Email       string   `json:"email"`
	UserCreated bool     `json:"user_created"`
	Rule        string   `json:"rule"` // "added" or "updated"
	Revoked     []string `json:"revoked"`
	NotRevoked  []struct {
		Jti string `json:"jti"`
		Exp int64  `json:"exp"`
	} `json:"not_revoked"`
}

// memberRemoved is the answer of POST /member-remove, on 200 and, with Error, on the refusals after the rule was
// deleted (409, 502): the publication's fields (revokeAnswer) when live passes were revoked, the member's, and the
// owner's passes for the member's name, which member remove names and does not revoke.
type memberRemoved struct {
	revokeAnswer
	Email          string   `json:"email"`
	RuleDeleted    bool     `json:"rule_deleted"`
	DevicesRemoved []string `json:"devices_removed"`
	Revoked        []string `json:"revoked"`
	NotRevoked     []struct {
		Jti string `json:"jti"`
		Exp int64  `json:"exp"`
	} `json:"not_revoked"`
	OwnerPasses []struct {
		Jti string `json:"jti"`
		Sub string `json:"sub"`
		Exp int64  `json:"exp"`
	} `json:"owner_passes"`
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
		if err := checkDays(*days); err != nil {
			return err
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
	status, err := memberCall(iss, "/member-add", body, &answer)
	if err != nil {
		return err
	}
	who := withoutControls(answer.Email)
	if answer.Sub != "" {
		out.print(answer.line(answer.Email))
	}
	printResults(answer.revokeAnswer, out)
	if status != http.StatusOK {
		return fmt.Errorf("the issuer: %s%s", withoutControls(answer.Error), stillLive(answer.NotRevoked))
	}
	if answer.Rule == "updated" {
		revoked := "every live pass of theirs is inside it"
		if len(answer.Revoked) > 0 {
			revoked = fmt.Sprintf("their live passes wider than it are revoked (%d: %s; owner record rev_seq %d, devices take it within 5 min), and their next info or exec gets a pass by the new rule",
				len(answer.Revoked), withoutControls(strings.Join(answer.Revoked, ",")), answer.RevSeq)
		}
		out.say("updated the rule of %s (%s): %s", who, withoutControls(answer.Sub), revoked)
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

// memberCall is POST of the member add or remove body: 200, and also 409 or 502 with the answer's fields (what was done
// before the refusal); any other status is the issuer's error.
func memberCall(iss *issuer, route string, body, answer any) (int, error) {
	status, raw, err := iss.function(http.MethodPost, route, body)
	if err != nil {
		return status, err
	}
	if status != http.StatusOK && status != http.StatusConflict && status != http.StatusBadGateway {
		return status, fmt.Errorf("the issuer answered %d to POST %s: %s", status, route, errorText(raw))
	}
	if err := json.Unmarshal(raw, answer); err != nil {
		return status, fmt.Errorf("the issuer's answer to POST %s is not the JSON of the contract: %w", route, err)
	}
	return status, nil
}

// printResults prints what each gateway answered to the owner record, the issuer's text cleaned as errorText cleans it.
func printResults(answer revokeAnswer, out *output) {
	for _, result := range answer.Results {
		out.print(fmt.Sprintf("%s  %s  %s", withoutControls(result.Gateway), withoutControls(fmt.Sprint(result.Status)), withoutControls(result.Detail)))
	}
}

// stillLive names the passes the issuer could not revoke, each with its expiry, for an error: "" when none.
func stillLive(passes []struct {
	Jti string `json:"jti"`
	Exp int64  `json:"exp"`
}) string {
	if len(passes) == 0 {
		return ""
	}
	named := make([]string, 0, len(passes))
	for _, pass := range passes {
		named = append(named, fmt.Sprintf("%s until %s", withoutControls(pass.Jti), passExpiry(float64(pass.Exp))))
	}
	return "; still valid: " + strings.Join(named, ", ")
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

// memberRemove deletes the member's rule and the devices they added, then revokes their live passes (design §3.12.4):
// 200; 502 when the record was stored but not published, or the board could not be read; 409 when a newer record is
// on the board or the passes do not fit the owner record now. The rule is deleted in every case the issuer answered.
// The owner's own passes for the member's name are listed with the command that revokes each.
func memberRemove(iss *issuer, email string, out *output) error {
	var answer memberRemoved
	status, err := memberCall(iss, "/member-remove", map[string]string{"email": email}, &answer)
	if err != nil {
		return err
	}
	printResults(answer.revokeAnswer, out)
	who := withoutControls(email)
	done := "their rule is deleted"
	if !answer.RuleDeleted {
		done = "they had no rule"
	}
	if len(answer.DevicesRemoved) > 0 {
		done += fmt.Sprintf("; the devices they added are off the list: %s (each keeps running until sudo device-access uninstall on it, and a pass granted before still works on it until it expires)",
			withoutControls(strings.Join(answer.DevicesRemoved, ",")))
	}
	for _, pass := range answer.OwnerPasses {
		out.say("a pass you signed with device-access pass for %s stays valid until %s: revoke it with device-access revoke %s",
			withoutControls(pass.Sub), passExpiry(float64(pass.Exp)), withoutControls(pass.Jti))
	}
	if status != http.StatusOK {
		out.say("removing %s: %s", who, done)
		return fmt.Errorf("the issuer: %s%s", withoutControls(answer.Error), stillLive(answer.NotRevoked))
	}
	switch {
	case len(answer.Revoked) > 0:
		out.say("removed %s: %s; their live passes are revoked (%d: %s); the issuer published owner record rev_seq %d; devices take it within 5 min",
			who, done, len(answer.Revoked), withoutControls(strings.Join(answer.Revoked, ",")), answer.RevSeq)
	case answer.RevSeq > 0:
		out.say("removed %s: %s; their passes were revoked before, and the issuer published owner record rev_seq %d with them", who, done, answer.RevSeq)
	case answer.RuleDeleted || len(answer.DevicesRemoved) > 0:
		out.say("removed %s: %s; they held no live pass", who, done)
	default:
		return errors.New(who + " has no rule, added no device and holds no live pass: nothing changed")
	}
	return nil
}
