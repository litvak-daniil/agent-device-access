package cli

import (
	"flag"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const maxTimeoutS = 600

// me is GET /me. Name is "" for a user who is no member; a device's LastSeen is 0 before its first take.
type me struct {
	Email   string     `json:"email"`
	Name    string     `json:"name"`
	Owner   bool       `json:"owner"`
	AAL     string     `json:"aal"`
	Kinds   []string   `json:"kinds"`
	Devices []meDevice `json:"devices"`
}

type meDevice struct {
	Name        string   `json:"name"`
	NodeKey     string   `json:"node_key"`
	Kinds       []string `json:"kinds"`
	LastSeen    float64  `json:"last_seen"`
	NodeVersion string   `json:"node_version"`
}

func runStatus(e *env, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	var who me
	if err := e.function(http.MethodGet, "/me", nil, &who); err != nil {
		return err
	}
	e.out.print("hub " + e.link.URL)
	switch {
	case who.Owner:
		e.out.print(fmt.Sprintf("%s: the owner (%s)", who.Email, who.AAL))
	case who.Name == "":
		e.out.print(fmt.Sprintf("%s: not a member of this hub; ask the owner to add you", who.Email))
	default:
		e.out.print(fmt.Sprintf("%s: the member %s, kinds %s", who.Email, who.Name, strings.Join(who.Kinds, ",")))
	}
	printDevices(e, who.Devices)
	return nil
}

func runDevices(e *env, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	var who me
	if err := e.function(http.MethodGet, "/me", nil, &who); err != nil {
		return err
	}
	printDevices(e, who.Devices)
	return nil
}

func printDevices(e *env, devices []meDevice) {
	if len(devices) == 0 {
		e.out.say("no device here yet: the owner's device-access add <device> adds one")
	}
	for _, d := range devices {
		version := d.NodeVersion
		if version == "" {
			version = "-"
		}
		e.out.print(fmt.Sprintf("%s  %s  node %s  kinds %s  node key %s", d.Name, lastTakeText(d.LastSeen), version, strings.Join(d.Kinds, ","), d.NodeKey))
	}
}

func runInfo(e *env, args []string) error {
	flags := flag.NewFlagSet("info", flag.ContinueOnError)
	agent := flags.String("agent", "", "")
	device, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 {
		return errUsage
	}
	answer, err := e.order(device, "info", map[string]any{}, *agent, 0)
	if err != nil {
		return err
	}
	if answer.Decision != "accepted" {
		return fmt.Errorf("%s %s the order: %s", device, answer.Decision, answer.Reason)
	}
	fmt.Fprintln(e.out.stdout, answer.Output)
	return nil
}

// The command's words are joined with spaces, as ssh does.
func runExec(e *env, args []string) error {
	flags := flag.NewFlagSet("exec", flag.ContinueOnError)
	agent := flags.String("agent", "", "")
	timeout := flags.Int("timeout-s", 60, "")
	device, words, err := positional(args, flags)
	if err != nil || len(words) == 0 {
		return errUsage
	}
	if *timeout < 1 || *timeout > maxTimeoutS {
		return fmt.Errorf("--timeout-s %d is not 1 to %d", *timeout, maxTimeoutS)
	}
	answer, err := e.order(device, "exec", map[string]any{"cmd": strings.Join(words, " "), "timeout_s": *timeout}, *agent, *timeout)
	if err != nil {
		return err
	}
	fmt.Fprint(e.out.stdout, answer.Output)
	if answer.Decision != "accepted" || answer.ExitCode == nil {
		e.out.say("device-access: %s %s the order: %s", device, answer.Decision, answer.Reason)
		return exitCode(execFailed)
	}
	return exitCode(*answer.ExitCode)
}

// lastTakeText says a device's last_seen, its last take of orders (an order's arrival or its connection to the hub
// opening again, never a timer): "no order taken yet" for 0, else "last order taken", the time and how long ago it was.
func lastTakeText(unix float64) string {
	if unix == 0 {
		return "no order taken yet"
	}
	at := time.Unix(int64(unix), 0)
	return "last order taken " + at.UTC().Format("2006-01-02 15:04:05 UTC") + " (" + durationText(time.Since(at).Round(time.Second)) + " ago)"
}

// durationText reads like "1 day", "23 hours 41 min", "10 min" or "30 s", not like Go's "23h41m0s".
func durationText(d time.Duration) string {
	const day = 24 * time.Hour
	if d < 0 {
		return "-" + durationText(-d)
	}
	if d > 0 && d < time.Second {
		return fmt.Sprintf("%d ms", d.Milliseconds())
	}
	d = d.Round(time.Second)
	if d >= day && d%day == 0 {
		return countText(int(d/day), "day")
	}
	var parts []string
	if hours := int(d / time.Hour); hours > 0 {
		parts = append(parts, countText(hours, "hour"))
	}
	if minutes := int(d % time.Hour / time.Minute); minutes > 0 {
		parts = append(parts, fmt.Sprintf("%d min", minutes))
	}
	if seconds := int(d % time.Minute / time.Second); seconds > 0 || len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("%d s", seconds))
	}
	return strings.Join(parts, " ")
}

// countText is "1 day" or "7 days".
func countText(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}
