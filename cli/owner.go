package cli

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// downloadURL admits nothing a shell would read differently inside single quotes.
var (
	downloadURL = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%+/-]*)?$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// add prints the one line that installs the device and joins it; it does not wait for the join.
func runAdd(e *env, args []string) error {
	flags := flag.NewFlagSet("add", flag.ContinueOnError)
	osName := flags.String("os", "linux", "")
	arch := flags.String("arch", "", "")
	url := flags.String("download-url", "", "")
	sum := flags.String("sha256", "", "")
	kindsText := flags.String("kinds", "info,exec", "")
	device, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 {
		return errUsage
	}
	target, err := findDeviceOS(*osName)
	if err != nil {
		return err
	}
	kinds := commaList(*kindsText)
	switch {
	case !wire.NamePattern.MatchString(device):
		return fmt.Errorf("%q is not a name: 1-64 letters, digits, - or _", device)
	case *arch != "" && *url != "":
		return errors.New("give --arch or --download-url, not both")
	case *arch != "" && !slices.Contains(target.archNames(), *arch):
		return fmt.Errorf("--arch %q is not one of the release's for %s: %s", *arch, target.name, strings.Join(target.archNames(), ", "))
	case *sum != "" && *arch == "" && *url == "":
		return errors.New("--sha256 is the sha256 of one file: give it with --arch or --download-url")
	case *url != "" && !downloadURL.MatchString(*url):
		return fmt.Errorf("the download URL %q is not http(s)://<host>[:<port>][/<path>]", *url)
	case *sum != "" && !sha256Hex.MatchString(*sum):
		return fmt.Errorf("--sha256 %q is not 64 lowercase hex characters (shasum -a 256 of the file at the URL)", *sum)
	}
	if err := wire.CheckKinds(kinds); err != nil {
		return err
	}
	downloads := target.downloads(*arch, *url, *sum)
	if err := readChecksums(downloads); err != nil {
		return fmt.Errorf("add prints no line without the download's sha256: %v; give --sha256 <hex of the file> with --arch or --download-url", err)
	}
	var reply struct {
		Invite string `json:"invite"`
	}
	body := map[string]any{"name": device, "kinds": kinds, "hub": e.link.URL, "hub_key": e.link.Key}
	if err := e.function(http.MethodPost, "/devices/add", body, &reply); err != nil {
		return err
	}
	// join checks the same; a line that would fail there is not printed.
	invite, err := wire.OpenInvite(reply.Invite, time.Now())
	if err == nil && (invite.Name != device || invite.Hub != e.link.URL || invite.HubKey != e.link.Key) {
		err = fmt.Errorf("it names %s on %s", invite.Name, invite.Hub)
	}
	if err != nil {
		return fmt.Errorf("the hub's invite is not one for %s on %s (%v): no line is printed", device, e.link.URL, err)
	}
	e.out.say("on %s, %s:", device, pasteWhere(target.name))
	e.out.print(oneLine(target.name, downloads, reply.Invite))
	e.out.say("the line works once, until %s; then device-access devices shows %s and when it last took an order",
		time.Unix(int64(invite.Exp), 0).UTC().Format("2006-01-02 15:04 UTC"), device)
	return nil
}

func runRemove(e *env, args []string) error {
	device, rest, err := positional(args, flag.NewFlagSet("remove", flag.ContinueOnError))
	if err != nil || len(rest) > 0 {
		return errUsage
	}
	if err := e.function(http.MethodPost, "/devices/remove", map[string]string{"name": device}, nil); err != nil {
		return err
	}
	e.out.say("removed %s: its login and its orders are deleted; it keeps running until sudo device-access uninstall runs on it", device)
	return nil
}

func runLink(e *env, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	if e.link.URL == "" {
		return errNoHub
	}
	e.out.print(e.link.String())
	e.out.say("the line above is the hub link: give it to the members, who run device-access login <hub link>; it holds the project URL and its publishable key, both public")
	return nil
}

func runMember(e *env, args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "add":
		return memberAdd(e, args[1:])
	case "remove":
		if len(args) != 2 || strings.HasPrefix(args[1], "-") {
			return errUsage
		}
		if err := e.function(http.MethodPost, "/members/remove", map[string]string{"email": args[1]}, nil); err != nil {
			return err
		}
		e.out.say("removed %s: their login and their orders are deleted", args[1])
		return nil
	case "list":
		if len(args) != 1 {
			return errUsage
		}
		return memberList(e)
	}
	return errUsage
}

// The hub uses a password only for an email that has no login yet, and returns one only when it made it.
func memberAdd(e *env, args []string) error {
	flags := flag.NewFlagSet("member add", flag.ContinueOnError)
	devices := flags.String("devices", "", "")
	kinds := flags.String("kinds", "info,exec", "")
	name := flags.String("name", "", "")
	passwordStdin := flags.Bool("password-stdin", false, "")
	email, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 || *devices == "" {
		return errUsage
	}
	if *name == "" {
		*name = memberName(email)
	}
	body := map[string]any{"email": email, "name": *name, "devices": commaList(*devices), "kinds": commaList(*kinds)}
	if *passwordStdin {
		password, err := newPrompt(e.out).line("password (one line of stdin):")
		if err != nil {
			return err
		}
		body["password"] = password
	}
	var reply struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := e.function(http.MethodPost, "/members/add", body, &reply); err != nil {
		return err
	}
	e.out.say("%s is the member %s: devices %s, kinds %s", reply.Email, reply.Name, *devices, *kinds)
	if reply.Password == "" {
		e.out.say("they log in with device-access login <hub link> (device-access link prints it)")
		return nil
	}
	e.out.print(emailEnv + "=" + reply.Email)
	e.out.print(passwordEnv + "=" + reply.Password)
	e.out.say("the two lines above are the login the hub made for %s, shown only now: an agent takes them as its environment with %s=<hub link>; a person types them into device-access login --password", reply.Email, hubEnv)
	return nil
}

// memberName is the part of email before @, each character a name may not hold made a -.
func memberName(email string) string {
	local, _, _ := strings.Cut(email, "@")
	name := strings.Map(func(r rune) rune {
		if 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '-'
	}, local)
	return name[:min(len(name), 64)]
}

func memberList(e *env) error {
	var members []struct {
		Email   string   `json:"email"`
		Name    string   `json:"name"`
		Devices []string `json:"devices"`
		Kinds   []string `json:"kinds"`
		AddedAt float64  `json:"added_at"`
	}
	if err := e.function(http.MethodGet, "/members", nil, &members); err != nil {
		return err
	}
	if len(members) == 0 {
		e.out.say("no member yet: device-access member add <email> --devices <device> adds one")
	}
	for _, m := range members {
		e.out.print(fmt.Sprintf("%s  %s  devices %s  kinds %s  added %s", m.Name, m.Email, strings.Join(m.Devices, ","), strings.Join(m.Kinds, ","),
			time.Unix(int64(m.AddedAt), 0).UTC().Format("2006-01-02")))
	}
	return nil
}
