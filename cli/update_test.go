package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/node"
)

// TestTheDevicesArchPicksTheReleaseBinary: info names the arch as uname -m, %PROCESSOR_ARCHITECTURE% or Go does, and
// the OS as Go does (or as add's --os); each names one binary of the release.
func TestTheDevicesArchPicksTheReleaseBinary(t *testing.T) {
	for _, c := range []struct{ os, arch, asset string }{
		{"linux", "aarch64", "device-access-linux-arm64"}, {"linux", "arm64", "device-access-linux-arm64"},
		{"linux", "x86_64", "device-access-linux-amd64"}, {"linux", "amd64", "device-access-linux-amd64"},
		{"linux", "armv7l", "device-access-linux-armv7"}, {"linux", "armv8l", "device-access-linux-armv7"},
		{"linux", "armv7", "device-access-linux-armv7"}, {"linux", "armv6l", "device-access-linux-armv6"},
		{"linux", "armv6", "device-access-linux-armv6"},
		{"darwin", "arm64", "device-access-darwin-arm64"}, {"darwin", "x86_64", "device-access-darwin-amd64"},
		{"macos", "arm64", "device-access-darwin-arm64"},
		{"windows", "AMD64", "device-access-windows-amd64.exe"}, {"windows", "amd64", "device-access-windows-amd64.exe"},
		{"windows", "ARM64", "device-access-windows-arm64.exe"},
	} {
		d, arch, err := releaseBinaryOf(deviceFacts{OS: c.os, Arch: &c.arch})
		if err != nil || d.asset(arch) != c.asset {
			t.Errorf("%s %s: %s %v, want %s", c.os, c.arch, d.asset(arch), err, c.asset)
		}
	}
	for _, c := range []struct{ os, arch, err string }{
		{"linux", "mips", `the release has no linux binary for the arch "mips", only for arm64, amd64, armv7, armv6`},
		{"windows", "x86", `the release has no windows binary for the arch "x86", only for amd64, arm64`},
		{"freebsd", "amd64", `the device runs "freebsd", an OS the release has no binary for`},
	} {
		if _, _, err := releaseBinaryOf(deviceFacts{OS: c.os, Arch: &c.arch}); err == nil || err.Error() != c.err {
			t.Errorf("%s %s: %v", c.os, c.arch, err)
		}
	}
	if _, _, err := releaseBinaryOf(deviceFacts{OS: "linux"}); err == nil || err.Error() != "the device's info names no arch" {
		t.Errorf("no arch: %v", err)
	}
}

// TestTheUpdateLinesOfEachOS: the exec orders, whole. The download goes to a new temp file and runs only when its
// sha256 matches; the installed binary rolls back; the status and the log are read with the shell's own command.
func TestTheUpdateLinesOfEachOS(t *testing.T) {
	const url, sum = "https://dl.example/device-access", "abababababababababababababababababababababababababababababababab"
	for _, c := range []struct{ os, want string }{
		{"linux", `f=$(mktemp) && curl -fsSLo "$f" 'https://dl.example/device-access' && if echo "` + sum + `  $f" | sha256sum -c - >/dev/null; then chmod +x "$f" && "$f" upgrade --binary "$f" --detach; ` +
			`else echo "device-access: the download of https://dl.example/device-access does not match its sha256" >&2; rm -f "$f"; false; fi`},
		{"macos", `f=$(mktemp) && curl -fsSLo "$f" 'https://dl.example/device-access' && if echo "` + sum + `  $f" | shasum -a 256 -c - >/dev/null; then chmod +x "$f" && "$f" upgrade --binary "$f" --detach; ` +
			`else echo "device-access: the download of https://dl.example/device-access does not match its sha256" >&2; rm -f "$f"; false; fi`},
		{"windows", `powershell -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; ` +
			`[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; ` +
			`$f=Join-Path $env:TEMP ('device-access-'+[guid]::NewGuid()+'.exe'); Invoke-WebRequest -UseBasicParsing 'https://dl.example/device-access' -OutFile $f; ` +
			`if(([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($f))) -replace '-') -ne '` + sum + `')` +
			`{Remove-Item $f; throw 'device-access: the download of https://dl.example/device-access does not match its sha256'}; & $f upgrade --binary $f --detach; exit $LASTEXITCODE"`},
	} {
		if got := startScript(c.os, url, sum); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.os, got, c.want)
		}
	}
	// cmd.exe strips only the outer quotes of what follows /C (exec_windows.go), so the script may hold none.
	inner := strings.TrimSuffix(strings.TrimPrefix(startScript("windows", url, sum), `powershell -NoProfile -NonInteractive -Command "`), `"`)
	if strings.ContainsAny(inner, `"%`) {
		t.Errorf("the PowerShell script holds a double quote or a %%: %s", inner)
	}
	linux, windows := fakeFiles(t, "linux"), fakeFiles(t, "windows")
	for got, want := range map[string]string{
		rollbackScript("linux", linux):                  `b='/usr/local/bin/device-access'; [ -x "$b" ] || b='/var/lib/device-access.upgrade/supervisor'; "$b" upgrade --rollback --detach`,
		rollbackScript("windows", windows):              `"%ProgramFiles%\device-access\device-access.exe" upgrade --rollback --detach`,
		readScript("linux", linux.Status):               `cat '/var/lib/device-access.upgrade/status.json'`,
		readScript("macos", fakeFiles(t, "darwin").Log): `cat '/var/db/device-access.upgrade/upgrade.log'`,
		readScript("windows", windows.Status):           `type "%ProgramData%\device-access.upgrade\status.json"`,
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

// upgradingDevice answers update's and rollback's orders: info with its OS and arch and the next of versions, the start
// with startCode, each read of the status with the next of statuses ("" for an order that got no answer, as while
// the node restarts), the log with log. The last version and the last status repeat.
type upgradingDevice struct {
	os, arch  string
	versions  []string
	startCode int
	statuses  []string
	log       string
	lines     []string // every exec line, in order
}

func (f *upgradingDevice) info() (deviceFacts, error) {
	return deviceFacts{OS: f.os, Arch: &f.arch, NodeVersion: next(&f.versions)}, nil
}

func (f *upgradingDevice) exec(line string, _ int) (string, int, error) {
	f.lines = append(f.lines, line)
	switch {
	case strings.Contains(line, "upgrade --"):
		return "upgrade to " + ReleaseTag + " started outside the node's service (the systemd unit device-access-upgrade)\n", f.startCode, nil
	case strings.Contains(line, "status.json"):
		if status := next(&f.statuses); status != "" {
			return status + "\n", 0, nil
		}
		return "", 0, errors.New("no answer within 50s")
	case strings.Contains(line, "upgrade.log"):
		return f.log, 0, nil
	}
	return "", 127, nil
}

// fakeFiles are the files of an install on the OS.
func fakeFiles(t *testing.T, goos string) node.DeviceFiles {
	t.Helper()
	files, err := node.DeviceFilesOf(goos)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func next(values *[]string) string {
	value := (*values)[0]
	if len(*values) > 1 {
		*values = (*values)[1:]
	}
	return value
}

func testUpdater(device deviceOrders) (updater, *bytes.Buffer) {
	var stderr bytes.Buffer
	return updater{device: "jetson-1", orders: device, wait: 5 * time.Second, every: 0, out: &output{stdout: &bytes.Buffer{}, stderr: &stderr}}, &stderr
}

// The statuses of an upgrade to this binary's release, the default target of update.
var (
	runningStatus = strings.ReplaceAll(`{"status":"running","action":"upgrade","from":"","to":"TAG","started":"2026-12-01T10:00:00Z"}`, "TAG", ReleaseTag)
	okStatus      = strings.ReplaceAll(`{"status":"ok","action":"upgrade","from":"16b7710","to":"TAG","started":"2026-12-01T10:00:00Z","finished":"2026-12-01T10:01:00Z","detail":"node TAG runs"}`, "TAG", ReleaseTag)
)

// TestUpdateFromTheReleaseWaitsUntilTheDeviceSaysOK: the node of 16b7710 on an aarch64 Jetson gets the release's arm64
// binary with the sha256 the release serves; update reads the status through the node's restart (no answer, then
// running, then ok) and ends when info says the new version.
func TestUpdateFromTheReleaseWaitsUntilTheDeviceSaysOK(t *testing.T) {
	fakeGitHubRelease(t)
	device := &upgradingDevice{os: "linux", arch: "aarch64", versions: []string{"16b7710", ReleaseTag}, statuses: []string{runningStatus, "", runningStatus, okStatus}}
	u, stderr := testUpdater(device)
	target, err := newUpdateTarget("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := u.update(target); err != nil {
		t.Fatalf("update: %v\n%s", err, stderr)
	}
	asset := "device-access-linux-arm64"
	if want := startScript("linux", ReleaseURL+asset, sumOf(asset)); device.lines[0] != want {
		t.Fatalf("the start order %q, want %q", device.lines[0], want)
	}
	said := stderr.String()
	for _, line := range []string{
		"jetson-1: linux arm64, node 16b7710; updating it from " + ReleaseURL + asset,
		"jetson-1: upgrade to " + ReleaseTag + " started outside the node's service",
		"jetson-1: upgrade to " + ReleaseTag + ": running",
		"jetson-1: no status (the node may be restarting): no answer within 50s",
		"jetson-1: upgrade ok: node " + ReleaseTag + " runs",
	} {
		if !strings.Contains(said, line) {
			t.Errorf("update did not say %q:\n%s", line, said)
		}
	}
	if strings.Count(said, "running\n") != 2 {
		t.Errorf("update repeats a state it said already:\n%s", said)
	}
}

// TestUpdateSaysRolledBackWithTheDevicesLog: when the device rolled back, update fails saying so, after the last lines
// of the device's upgrade log.
func TestUpdateSaysRolledBackWithTheDevicesLog(t *testing.T) {
	rolledBack := `{"status":"rolled-back","action":"upgrade","from":"16b7710","to":"broken","detail":"the upgrade to broken did not take; node 16b7710 runs again"}`
	logLines := make([]string, 0, 50)
	for i := range 50 {
		logLines = append(logLines, "2026-12-01T10:00:00Z line "+string(rune('a'+i%26)))
	}
	device := &upgradingDevice{os: "linux", arch: "x86_64", versions: []string{"16b7710"}, statuses: []string{runningStatus, rolledBack}, log: strings.Join(logLines, "\n") + "\n"}
	u, stderr := testUpdater(device)
	err := u.update(updateTarget{downloadURL: "http://127.0.0.1:8000/broken", sha256: strings.Repeat("ab", 32)})
	if err == nil || err.Error() != "jetson-1 rolled back: the upgrade to broken did not take; node 16b7710 runs again" {
		t.Fatalf("update: %v", err)
	}
	if said := stderr.String(); !strings.Contains(said, "the last 40 lines of /var/lib/device-access.upgrade/upgrade.log:\n  "+logLines[10]+"\n") || !strings.HasSuffix(said, logLines[49]+"\n") {
		t.Fatalf("the log shown:\n%s", said)
	}
	if last := device.lines[len(device.lines)-1]; last != `cat '/var/lib/device-access.upgrade/upgrade.log'` {
		t.Fatalf("the log was read with %q", last)
	}
}

// TestUpdateEndsWhenTheWaitRunsOut: a status that stays running ends update after --wait, with the device's log.
func TestUpdateEndsWhenTheWaitRunsOut(t *testing.T) {
	device := &upgradingDevice{os: "linux", arch: "aarch64", versions: []string{"16b7710"}, statuses: []string{runningStatus}, log: "the last line\n"}
	u, stderr := testUpdater(device)
	u.wait = 0
	err := u.update(updateTarget{downloadURL: "https://dl.example/d", sha256: strings.Repeat("ab", 32)})
	if err == nil || !strings.Contains(err.Error(), "jetson-1: no outcome of the upgrade within 0s; the last: upgrade to "+ReleaseTag+": running") {
		t.Fatalf("update: %v", err)
	}
	if !strings.Contains(stderr.String(), "  the last line\n") {
		t.Fatalf("no log:\n%s", stderr)
	}
}

// TestUpdateRefusesAReleaseBinaryOfAnotherVersion: a release binary whose version is not its tag is a failure, even
// when the device took it.
func TestUpdateRefusesAReleaseBinaryOfAnotherVersion(t *testing.T) {
	fakeGitHubRelease(t)
	other := strings.ReplaceAll(okStatus, `"to":"`+ReleaseTag+`"`, `"to":"v0.0.1-other"`)
	device := &upgradingDevice{os: "linux", arch: "aarch64", versions: []string{"16b7710"}, statuses: []string{other}}
	u, _ := testUpdater(device)
	err := u.update(updateTarget{version: ReleaseTag})
	if err == nil || err.Error() != "jetson-1 installed node v0.0.1-other, which is not "+ReleaseTag+": the release's binary says another version" {
		t.Fatalf("update: %v", err)
	}
}

// TestUpdateStopsWhenTheDeviceDidNotStartIt: a start order that exits non-zero (a sha256 that does not match, an
// upgrade running already) ends update at once.
func TestUpdateStopsWhenTheDeviceDidNotStartIt(t *testing.T) {
	device := &upgradingDevice{os: "darwin", arch: "arm64", versions: []string{"v0.7.0"}, startCode: 1, statuses: []string{okStatus}}
	u, _ := testUpdater(device)
	err := u.update(updateTarget{downloadURL: "https://dl.example/d", sha256: strings.Repeat("ab", 32)})
	if err == nil || err.Error() != "jetson-1 did not start the upgrade (exit 1), and changed nothing" || len(device.lines) != 1 {
		t.Fatalf("update: %v after %q", err, device.lines)
	}
	if !strings.Contains(device.lines[0], "shasum -a 256 -c -") {
		t.Fatalf("a Mac's start order %q", device.lines[0])
	}
}

// TestRollbackRunsTheInstalledBinary: on Windows the installed binary's upgrade --rollback, the status read with
// type, and the end when info says the version the status names.
func TestRollbackRunsTheInstalledBinary(t *testing.T) {
	rolled := `{"status":"ok","action":"rollback","from":"v0.8.0","to":"v0.7.0","detail":"node v0.7.0 runs"}`
	device := &upgradingDevice{os: "windows", arch: "AMD64", versions: []string{"v0.8.0", "v0.8.0", "v0.7.0"}, statuses: []string{rolled}}
	u, stderr := testUpdater(device)
	if err := u.rollback(); err != nil {
		t.Fatalf("rollback: %v\n%s", err, stderr)
	}
	want := []string{
		`"%ProgramFiles%\device-access\device-access.exe" upgrade --rollback --detach`,
		`type "%ProgramData%\device-access.upgrade\status.json"`,
		`type "%ProgramData%\device-access.upgrade\status.json"`,
	}
	if strings.Join(device.lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("the orders %q", device.lines)
	}
	if !strings.Contains(stderr.String(), "jetson-1: the rollback says ok, but info says node v0.8.0") {
		t.Fatalf("rollback said:\n%s", stderr)
	}
}

// TestUpdatesFlags: --version or --download-url with --sha256; the device's upgrade takes --binary or --rollback.
func TestUpdatesFlags(t *testing.T) {
	newIssuerTest(t)
	t.Setenv(issuerEnv, "")
	sum := strings.Repeat("ab", 32)
	checkDispatch(t, []dispatchCase{
		{[]string{"update"}, 2, usageStart},
		{[]string{"update", "jetson-1", "now"}, 2, usageStart},
		{[]string{"update", "jetson-1", "--wait", "0s"}, 2, usageStart},
		{[]string{"update", "jetson-1", "--version", "latest"}, 1, `device-access: --version "latest" is not a release tag such as ` + ReleaseTag},
		{[]string{"update", "jetson-1", "--version", "v0.8.0", "--download-url", "https://dl.example/d", "--sha256", sum}, 1, "give --version, or --download-url with --sha256, not both"},
		{[]string{"update", "jetson-1", "--download-url", "https://dl.example/d"}, 1, "--download-url and --sha256 go together"},
		{[]string{"update", "jetson-1", "--sha256", sum}, 1, "--download-url and --sha256 go together"},
		{[]string{"update", "jetson-1", "--download-url", "https://dl.example/d'x", "--sha256", sum}, 1, "is not http(s)://"},
		{[]string{"update", "jetson-1", "--download-url", "https://dl.example/d", "--sha256", "AB"}, 1, "is not 64 lowercase hex characters"},
		{[]string{"update", "jetson-1", "--version", "v0.8.0"}, 1, "device-access: no user: set " + bundleEnv},
		{[]string{"rollback"}, 2, usageStart},
		{[]string{"rollback", "jetson-1", "--wait", "-1s"}, 2, usageStart},
		{[]string{"rollback", "jetson-1"}, 1, "device-access: no user: set " + bundleEnv},
		{[]string{"upgrade"}, 2, usageStart},
		{[]string{"upgrade", "--binary", "d", "--rollback"}, 2, usageStart},
		{[]string{"upgrade", "--rollback", "now"}, 2, usageStart},
		{[]string{"upgrade", "--rollback", "--wait", "0s"}, 2, usageStart},
	})
	if target, err := newUpdateTarget("v0.8.0-rc1", "", ""); err != nil || target.version != "v0.8.0-rc1" {
		t.Fatalf("a release candidate's tag: %+v %v", target, err)
	}
}
