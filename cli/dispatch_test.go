package cli

import (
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
		{[]string{"join"}, 2, usageStart},
		{[]string{"join", "--gateways", "http://gateway.test"}, 2, usageStart},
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
	commands := [][]string{{"bogus"}, {"use"}, {"status", "--nope"}, {"revoke"}, {"init", "now"}, {"login", "now"}, {"mfa"}, {"request"}, {"approve", "a", "b"}}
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
		{[]string{"login", "now"}, 2, usageStart},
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
		{[]string{"approve", "-x"}, 2, usageStart},
		{[]string{"approve", "a", "b"}, 2, usageStart},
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
