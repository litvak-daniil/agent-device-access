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

// A member is a user the owner added with a rule; the member signs in with Google and gets passes by the rule.

// allDevices covers every device of the owner, present and future.
const allDevices = "*"

type ruleAnswer struct {
	Sub           string   `json:"sub"`
	Devices       []string `json:"devices"`
	Kinds         []string `json:"kinds"`
	MaxDays       int      `json:"max_days"`
	MayAddDevices bool     `json:"may_add_devices"`
}

func (r ruleAnswer) covers(device string) bool {
	return isAllDevices(r.Devices) || slices.Contains(r.Devices, device)
}

func isAllDevices(devices []string) bool { return len(devices) == 1 && devices[0] == allDevices }

func devicesText(devices []string) string {
	if isAllDevices(devices) {
		return "all"
	}
	return strings.Join(devices, ",")
}

func (r ruleAnswer) line(email string) string {
	adds := "does not add devices"
	if r.MayAddDevices {
		adds = "adds devices"
	}
	return fmt.Sprintf("%s  %s  devices %s  kinds %s  up to %d days  %s",
		withoutControls(r.Sub), withoutControls(email), withoutControls(devicesText(r.Devices)), withoutControls(strings.Join(r.Kinds, ",")), r.MaxDays, adds)
}

type registeredDevice struct {
	Name    string `json:"name"`
	NodeKey string `json:"node_key"`
}

// Live is nil from an issuer deployed before it; AllDevices is the owner's only.
type meAnswer struct {
	Email      string             `json:"email"`
	Admin      bool               `json:"admin"`
	Rule       *ruleAnswer        `json:"rule"`
	Registered []registeredDevice `json:"registered"`
	AllDevices []registeredDevice `json:"all_devices"`
	Live       *[]string          `json:"live"`
}

var errNoMe = errors.New("the issuer has no GET /me: its function was deployed before the member flow")

func (c *issuer) me() (meAnswer, error) {
	var answer meAnswer
	status, err := c.call(http.MethodGet, "/me", nil, &answer)
	if status == http.StatusNotFound {
		return answer, fmt.Errorf("%w (%v)", errNoMe, err)
	}
	return answer, err
}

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

type memberBody struct {
	Email         string   `json:"email"`
	Devices       []string `json:"devices"`
	Kinds         []string `json:"kinds"`
	MaxDays       int      `json:"max_days"`
	MayAddDevices bool     `json:"may_add_devices"`
}

// memberAdded is the answer on 200, and with Error on 409 and 502, when passes outside the new rule stayed live.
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

// memberRemoved is the answer on 200, and with Error on 409 and 502 after the rule was deleted.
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
		return releasedLeft(who, answer.NotRevoked, "member add")
	}
	created := "an existing user of the project"
	if answer.UserCreated {
		created = "a new user of the project, confirmed, without a password"
	}
	out.say("added %s as %s, %s: they sign in with Google under that email. Give them the sign-in link (device-access link) and two commands: device-access login <sign-in link>, then device-access exec <device> -- uname -a",
		who, withoutControls(answer.Sub), created)
	return nil
}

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

func printResults(answer revokeAnswer, out *output) {
	for _, result := range answer.Results {
		out.print(fmt.Sprintf("%s  %s  %s", withoutControls(result.Gateway), withoutControls(fmt.Sprint(result.Status)), withoutControls(result.Detail)))
	}
}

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

// The rule is deleted in every case the issuer answered; the owner's own passes for the name are listed, not revoked.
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
	return releasedLeft(who, answer.NotRevoked, "member remove")
}

// releasedLeft fails the command when released passes did not fit, so the owner runs it again later.
func releasedLeft(who string, left []struct {
	Jti string `json:"jti"`
	Exp int64  `json:"exp"`
}, command string) error {
	if len(left) == 0 {
		return nil
	}
	return fmt.Errorf("no room in the owner record for every released pass of %s%s; run the same device-access %s again once a listed pass has left the record (a day after it expires)",
		who, stillLive(left), command)
}
