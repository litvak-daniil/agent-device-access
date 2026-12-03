package cli

import (
	"flag"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/litvak-daniil/agent-device-access/node"
)

const usageStart = "usage: device-access <command> ..."

var v4Commands = []string{
	"login", "mfa", "logout", "status", "info", "exec", "version",
	"add", "remove", "devices", "member", "link", "update",
	"join", "run", "check", "uninstall", "upgrade",
}

// usageNames is the command of each line of the usage that starts with two spaces and a lowercase letter.
func usageNames() []string {
	var names []string
	for _, line := range strings.Split(usage, "\n") {
		if len(line) > 2 && strings.HasPrefix(line, "  ") && 'a' <= line[2] && line[2] <= 'z' {
			name, _, _ := strings.Cut(line[2:], " ")
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names
}

func TestTheUsageListsExactlyTheCommandsOfV4(t *testing.T) {
	table := slices.Concat(slices.Collect(maps.Keys(commands)), slices.Collect(maps.Keys(deviceCommands)))
	for what, names := range map[string][]string{"the usage": usageNames(), "the table": table} {
		if !slices.Equal(slices.Sorted(slices.Values(names)), slices.Sorted(slices.Values(v4Commands))) {
			t.Errorf("%s names %v, want %v", what, slices.Sorted(slices.Values(names)), slices.Sorted(slices.Values(v4Commands)))
		}
	}
	for _, gone := range []string{"--sender", "DEVICE_ACCESS_BUNDLE", "DEVICE_ACCESS_ISSUER", "bundle", "pass <"} {
		if strings.Contains(usage, gone) {
			t.Errorf("the usage still names %q", gone)
		}
	}
}

// usageFlags is every --flag the usage's lines of the command name.
func usageFlags(command string) []string {
	var names []string
	for _, line := range strings.Split(usage, "\n") {
		if !strings.HasPrefix(line, "  "+command+" ") {
			continue
		}
		for _, word := range strings.Fields(line) {
			name, found := strings.CutPrefix(strings.Trim(word, "[]"), "--")
			if found && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return slices.Sorted(slices.Values(names))
}

func TestTheUsageNamesExactlyTheFlagsOfTheDevicesCommands(t *testing.T) {
	runSet, _ := dirFlags("run")
	checkSet, _ := dirFlags("check")
	joinSet, _ := joinFlags()
	uninstallSet, _ := uninstallFlags()
	upgradeSet, _ := upgradeFlags()
	for command, flags := range map[string]*flag.FlagSet{"run": runSet, "check": checkSet, "join": joinSet,
		"uninstall": uninstallSet, "upgrade": upgradeSet} {
		var accepted []string
		flags.VisitAll(func(f *flag.Flag) { accepted = append(accepted, f.Name) })
		if got, want := usageFlags(command), slices.Sorted(slices.Values(accepted)); !slices.Equal(got, want) {
			t.Errorf("the usage names %v for %s, which takes %v", got, command, want)
		}
	}
	_, opts := joinFlags()
	_, upgrade := upgradeFlags()
	for _, want := range []string{"--health-addr " + opts.HealthAddr + "]", "--wait " + strings.TrimSuffix(upgrade.wait.String(), "0s") + "]"} {
		if !strings.Contains(usage, want) {
			t.Errorf("the usage does not show the default %q", want)
		}
	}
	dir := node.DefaultDir
	if runtime.GOOS == "windows" { // the usage writes it as %ProgramData%\device-access
		dir = strings.Replace(dir, os.Getenv("ProgramData"), "%ProgramData%", 1)
	}
	if !strings.Contains(usage, dir) {
		t.Errorf("the usage does not name this system's state directory %s", dir)
	}
}

func TestTheDeviceCommandsOpenNoStore(t *testing.T) {
	newFakeHub(t)
	t.Setenv("DEVICE_ACCESS_STORE", "bogus")
	t.Setenv(hubEnv, "bogus")
	if code, stdout, stderr := runMain("version"); code != 0 || stdout != node.Version+"\n" || stderr != "" {
		t.Fatalf("version exit %d: %q %q", code, stdout, stderr)
	}
}

type dispatchCase struct {
	args   []string
	code   int
	stderr string
}

func checkDispatch(t *testing.T, cases []dispatchCase) {
	t.Helper()
	for _, c := range cases {
		code, _, stderr := runMain(c.args...)
		if code != c.code || !strings.Contains(stderr, c.stderr) {
			t.Errorf("%q: exit %d, want %d with %q in stderr: %s", c.args, code, c.code, c.stderr, stderr)
		}
	}
}

func TestABadConfigurationBeatsTheUsage(t *testing.T) {
	newFakeHub(t)
	t.Setenv(hubEnv, "https://ref.supabase.co")
	badLink := `device-access: DEVICE_ACCESS_HUB: "https://ref.supabase.co" is not a hub link https://<ref>.supabase.co#<publishable key>`
	for _, args := range [][]string{{"bogus"}, {"status", "--nope"}, {"login", "now"}, {"member", "a", "b"}, {"link"}} {
		checkDispatch(t, []dispatchCase{{args, 1, badLink}})
	}
	checkDispatch(t, []dispatchCase{{[]string{"exec"}, execFailed, badLink}})
	t.Setenv("DEVICE_ACCESS_STORE", "bogus")
	checkDispatch(t, []dispatchCase{{[]string{"exec", testDevice, "--", "true"}, execFailed, `DEVICE_ACCESS_STORE is "bogus"; it is keychain or file`}})
}

func TestUsageErrorsAndWhatACommandNeedsFirst(t *testing.T) {
	newFakeHub(t)
	t.Setenv(hubEnv, "")
	checkDispatch(t, []dispatchCase{
		{[]string{}, 2, usageStart},
		{[]string{"bogus"}, 2, usageStart},
		{[]string{"pass", "alice"}, 2, usageStart},
		{[]string{"exec"}, 2, usageStart},
		{[]string{"exec", testDevice}, 2, usageStart},
		{[]string{"exec", "--timeout-s", "5"}, 2, usageStart},
		{[]string{"exec", testDevice, "--sender", "claude", "--", "true"}, 2, usageStart},
		{[]string{"exec", testDevice, "--timeout-s", "0", "--", "true"}, execFailed, "--timeout-s 0 is not 1 to 600"},
		{[]string{"exec", testDevice, "--", "true"}, execFailed, "no hub link: run device-access login <hub link>"},
		{[]string{"info", testDevice, "now"}, 2, usageStart},
		{[]string{"status", "--nope"}, 2, usageStart},
		{[]string{"login", "--email", testEmail}, 2, usageStart},
		{[]string{"login", "--password", "--provider", "github"}, 2, usageStart},
		{[]string{"login", "a", "b"}, 2, usageStart},
		{[]string{"login", "--provider", "gitlab"}, 1, `--provider "gitlab" is not google or github`},
		{[]string{"login", "now"}, 1, `"now" is not a hub link`},
		{[]string{"mfa"}, 2, usageStart},
		{[]string{"mfa", "enroll", "now"}, 2, usageStart},
		{[]string{"member", "remove", "-x"}, 2, usageStart},
		{[]string{"member", "list", "now"}, 2, usageStart},
		{[]string{"devices", "now"}, 2, usageStart},
		{[]string{"login"}, 1, "no hub link: run device-access login <hub link>"},
		{[]string{"status"}, 1, "no hub link: run device-access login <hub link>"},
		{[]string{"link"}, 1, "no hub link"},
	})
}

func TestABadFlagReachesOnlyTheCLIsOwnStderr(t *testing.T) {
	newFakeHub(t)
	file, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = file
	t.Cleanup(func() {
		os.Stderr = previous
		_ = file.Close()
	})
	for _, name := range v4Commands {
		if name == "run" {
			continue
		}
		runMain(name, "x", "--nope")
		runMain(name, "--nope")
		if raw, _ := os.ReadFile(file.Name()); len(raw) > 0 {
			t.Errorf("%s --nope wrote to the process's stderr: %q", name, raw)
			_ = file.Truncate(0)
			_, _ = file.Seek(0, 0)
		}
	}
}
