package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/litvak-daniil/agent-device-access/node"
)

const (
	usageStart     = "usage: device-access <command> ..."
	badStoreText   = `DEVICE_ACCESS_STORE is "bogus"; it is keychain or file`
	noIssuerKeyErr = "DEVICE_ACCESS_ISSUER is set, but DEVICE_ACCESS_ISSUER_KEY is not"
)

type dispatchCase struct {
	args   []string
	code   int
	stderr string // a part of stderr; usageStart for the usage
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

// TestTheDeviceCommandsOpenNoStoreAndNoIssuer: on a device neither the owner's store nor the issuer is configured, so
// version and the device commands' usage and flag errors come before any of them is opened.
func TestTheDeviceCommandsOpenNoStoreAndNoIssuer(t *testing.T) {
	newIssuerTest(t)
	t.Setenv("DEVICE_ACCESS_STORE", "bogus")
	t.Setenv(issuerKeyEnv, "")
	if code, stdout, stderr := runMain("version"); code != 0 || stdout != node.Version+"\n" || stderr != "" {
		t.Fatalf("version exit %d: %q %q", code, stdout, stderr)
	}
	checkDispatch(t, []dispatchCase{
		{[]string{"check", "now"}, 2, usageStart},
		{[]string{"uninstall", "--bogus"}, 2, usageStart},
		{[]string{"uninstall", "--purge", "now"}, 2, usageStart},
		{[]string{"join", "--nope"}, 2, usageStart},
		{[]string{"join", "--gateways", "http://gateway.test", "now"}, 2, usageStart},
		{[]string{"join", "--gateways", "ftp://gateway.test"}, 1, `device-access: --gateways: "ftp://gateway.test" is not a http:// or https:// URL`},
		{[]string{"join", "-", "now"}, 2, usageStart},
		{[]string{"join", "-", "--nope"}, 2, usageStart},
		{[]string{"join", "-", "--gateways", "ftp://gateway.test"}, 1, `device-access: --gateways: "ftp://gateway.test" is not a http:// or https:// URL`},
	})
}

// TestEveryOtherCommandSaysABadConfigurationBeforeItsUsage: every command that is not a device's, an unknown one too,
// opens the store, then the issuer, before it reads its arguments: a bad configuration is the error (exit 1, 255 for
// exec), not the usage (exit 2); the store's comes before the issuer's.
func TestEveryOtherCommandSaysABadConfigurationBeforeItsUsage(t *testing.T) {
	newIssuerTest(t)
	checkDispatch(t, []dispatchCase{{[]string{"bogus"}, 2, usageStart}, {[]string{"use"}, 2, usageStart}})

	t.Setenv(issuerKeyEnv, "")
	commands := [][]string{{"bogus"}, {"use"}, {"status", "--nope"}, {"revoke"}, {"init", "now"}, {"login", "now"}, {"mfa"}, {"request"}, {"member", "a", "b"}}
	for _, args := range commands {
		checkDispatch(t, []dispatchCase{{args, 1, "device-access: " + noIssuerKeyErr}})
	}
	checkDispatch(t, []dispatchCase{{[]string{"exec"}, execFailed, "device-access: " + noIssuerKeyErr}})

	t.Setenv("DEVICE_ACCESS_STORE", "bogus")
	for _, args := range commands {
		checkDispatch(t, []dispatchCase{{args, 1, "device-access: " + badStoreText}})
	}
	checkDispatch(t, []dispatchCase{
		{[]string{"exec", "jetson-1", "--", "true"}, execFailed, "device-access: " + badStoreText},
		{[]string{"info", "jetson-1"}, 1, "device-access: " + badStoreText},
	})
}

// TestTheLocalModeChecksUsageAndFlagsBeforeItRefusesAnIssuerCommand: without DEVICE_ACCESS_ISSUER, login, mfa enroll
// and request say a usage or flag error first, and only then that they need the issuer; request refuses before it
// checks its devices and days.
func TestTheLocalModeChecksUsageAndFlagsBeforeItRefusesAnIssuerCommand(t *testing.T) {
	newIssuerTest(t)
	t.Setenv(issuerEnv, "")
	checkDispatch(t, []dispatchCase{
		{[]string{"login", "now"}, 1, `device-access: "now" is not a sign-in link <project URL>#<publishable key>`},
		{[]string{"login", "https://ref.supabase.test#key", "now"}, 2, usageStart},
		{[]string{"login", "--nope"}, 2, usageStart},
		{[]string{"login", "--provider", "google", "--password"}, 1, "device-access: give --provider for the browser's login, or --password with --email, not both"},
		{[]string{"login", "--email", testEmail}, 1, "not both"},
		{[]string{"login"}, 1, "device-access: login works only in the issuer mode"},
		{[]string{"login", "--password"}, 1, "device-access: login works only in the issuer mode"},
		{[]string{"mfa"}, 2, usageStart},
		{[]string{"mfa", "nope"}, 2, usageStart},
		{[]string{"mfa", "enroll", "now"}, 2, usageStart},
		{[]string{"mfa", "enroll"}, 1, "device-access: mfa enroll works only in the issuer mode"},
		{[]string{"request"}, 2, usageStart},
		{[]string{"request", "--kinds", "info"}, 2, usageStart},
		{[]string{"request", "jetson-1", "now"}, 2, usageStart},
		{[]string{"request", "jetson-1", "--nope"}, 2, usageStart},
		{[]string{"request", "bad/name"}, 1, "device-access: request works only in the issuer mode"},
		{[]string{"request", "jetson-1", "--days", "0"}, 1, "device-access: request works only in the issuer mode"},
		{[]string{"import", "now"}, 2, usageStart},
		{[]string{"member", "remove", "-x"}, 2, usageStart},
		{[]string{"member", "remove", "a", "b"}, 2, usageStart},
		// approve is gone with the approvals (design §3.12.1): an unknown command now.
		{[]string{"approve"}, 2, usageStart},
	})
}

// TestExecExits255WhenDeviceAccessFails, as ssh does; its usage is still exit 2, and info exits 1.
func TestExecExits255WhenDeviceAccessFails(t *testing.T) {
	newIssuerTest(t)
	t.Setenv(issuerEnv, "")
	noUser := "device-access: no user: set " + bundleEnv
	checkDispatch(t, []dispatchCase{
		{[]string{"exec", "jetson-1", "--", "true"}, execFailed, noUser},
		{[]string{"info", "jetson-1"}, 1, noUser},
		{[]string{"exec"}, 2, usageStart},
		{[]string{"exec", "jetson-1"}, 2, usageStart},
		{[]string{"exec", "--timeout-s", "5"}, 2, usageStart},
	})
}

// usageCommands is what the usage text names under each role's heading ("owner (...):" is the role owner): the first
// word of every line that starts with two spaces and a lowercase letter.
func usageCommands() map[string][]string {
	named := map[string][]string{}
	role := ""
	for _, line := range strings.Split(usage, "\n") {
		if line != "" && line[0] != ' ' {
			role, _, _ = strings.Cut(line, " ")
			continue
		}
		if len(line) > 2 && strings.HasPrefix(line, "  ") && 'a' <= line[2] && line[2] <= 'z' {
			name, _, _ := strings.Cut(line[2:], " ")
			if !slices.Contains(named[role], name) {
				named[role] = append(named[role], name)
			}
		}
	}
	return named
}

// TestABadFlagReachesOnlyTheCLIsOwnStderr: a command given a flag it does not know says the usage on its own stderr;
// package flag's error and help never reach the process's stderr past it. run is left out: it starts the node.
func TestABadFlagReachesOnlyTheCLIsOwnStderr(t *testing.T) {
	newIssuerTest(t)
	t.Setenv(issuerEnv, "")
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
	for _, names := range usageCommands() {
		for _, name := range names {
			if name == "run" {
				continue
			}
			runMain(name, "--nope")
			if raw, _ := os.ReadFile(file.Name()); len(raw) > 0 {
				t.Errorf("%s --nope wrote to the process's stderr: %q", name, raw)
				_ = file.Truncate(0)
				_, _ = file.Seek(0, 0)
			}
		}
	}
	if code, _, stderr := runMain("status", "--nope"); code != 2 || stderr != usage {
		t.Fatalf("status --nope: exit %d, stderr %q", code, stderr)
	}
	// A device name is no argument of status: it would show the default user, not the one asked for.
	if code, _, stderr := runMain("status", "jetson-1", "--sender", "claude"); code != 2 || stderr != usage {
		t.Fatalf("status jetson-1 --sender claude: exit %d, stderr %q", code, stderr)
	}
}

func sameNames(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// TestUsageAndTheRouterNameTheSameCommands: under each role's heading usage names exactly the commands the table
// gives that role. dispatch runs whatever the table names, so every command usage names is reachable, and the
// router takes no command usage does not name.
func TestUsageAndTheRouterNameTheSameCommands(t *testing.T) {
	table := map[string][]string{}
	for name, c := range commands {
		table[c.role] = append(table[c.role], name)
	}
	named := usageCommands()
	for role, names := range table {
		if !sameNames(named[role], names) {
			t.Errorf("usage names the %s commands %v, the table %v", role, named[role], names)
		}
	}
	for role, names := range named {
		if table[role] == nil {
			t.Errorf("usage names %v under the heading %q, which is no role of the table", names, role)
		}
	}
}
