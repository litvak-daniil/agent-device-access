package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/node"
)

// update and rollback: the user's side of an upgrade on a device (node/upgrade.go is the device's). Both use only the
// orders info and exec, which every node answers, the node of 16b7710 too: info says the device's OS, arch and node
// version; one exec order downloads the binary, checks its sha256 and runs its `upgrade --binary <it> --detach`, which
// starts the upgrade outside the node's service and returns at once; then exec orders read the upgrade's status.json
// until it says how the upgrade ended, and info confirms the version. On a rollback, or when the wait runs out, the
// device's upgrade log is printed, read with cat (type on Windows), which works whichever node runs by then.

const (
	updateDefaultWait = 5 * time.Minute
	// updatePollEvery spaces the orders that read the status: a few events a minute, well under what a relay takes
	// from one address (docs/reference.md, "Known limits" 4).
	updatePollEvery = 10 * time.Second
	// updateStartTimeoutS bounds the exec order that downloads the binary and starts the upgrade.
	updateStartTimeoutS = 300
	// updateReadTimeoutS bounds the exec orders that read the status and the log, and the one that starts a rollback.
	updateReadTimeoutS = 20
	updateLogLines     = 40
)

// releaseTagShape is a tag of this repository's releases: v0.7.0, or with a suffix such as v0.8.0-rc1. It goes into a
// URL inside single quotes, so it holds nothing a shell reads there.
var releaseTagShape = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

func runUpdate(e *env, args []string) error {
	flags := flag.NewFlagSet("update", flag.ContinueOnError)
	sender := flags.String("sender", os.Getenv("DEVICE_ACCESS_SENDER"), "")
	version := flags.String("version", "", "")
	url := flags.String("download-url", "", "")
	sum := flags.String("sha256", "", "")
	wait := flags.Duration("wait", updateDefaultWait, "")
	device, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 || *wait <= 0 {
		return errUsage
	}
	target, err := newUpdateTarget(*version, *url, *sum)
	if err != nil {
		return err
	}
	u := updater{device: device, orders: channelOrders{e: e, sender: *sender, device: device}, wait: *wait, every: updatePollEvery, out: e.out}
	return u.update(target)
}

func runRollback(e *env, args []string) error {
	flags := flag.NewFlagSet("rollback", flag.ContinueOnError)
	sender := flags.String("sender", os.Getenv("DEVICE_ACCESS_SENDER"), "")
	wait := flags.Duration("wait", updateDefaultWait, "")
	device, rest, err := positional(args, flags)
	if err != nil || len(rest) > 0 || *wait <= 0 {
		return errUsage
	}
	u := updater{device: device, orders: channelOrders{e: e, sender: *sender, device: device}, wait: *wait, every: updatePollEvery, out: e.out}
	return u.rollback()
}

// updateTarget is the binary update installs: a release's, by its tag, or one the user names with its sha256.
type updateTarget struct {
	version     string // the release's tag; "" with a download URL, whose binary says its version on the device
	downloadURL string
	sha256      string
}

// newUpdateTarget reads --version, or --download-url with --sha256; neither is this binary's release.
func newUpdateTarget(version, url, sum string) (updateTarget, error) {
	if url == "" && sum == "" {
		if version == "" {
			version = ReleaseTag
		}
		if !releaseTagShape.MatchString(version) {
			return updateTarget{}, fmt.Errorf("--version %q is not a release tag such as %s", version, ReleaseTag)
		}
		return updateTarget{version: version}, nil
	}
	if version != "" {
		return updateTarget{}, errors.New("give --version, or --download-url with --sha256, not both")
	}
	if url == "" || sum == "" {
		return updateTarget{}, errors.New("--download-url and --sha256 go together: the device checks the download against the sha256 before it runs it")
	}
	if !downloadURL.MatchString(url) {
		return updateTarget{}, fmt.Errorf("the download URL %q is not http(s)://<host>[:<port>][/<path>]", url)
	}
	if !sha256Hex.MatchString(sum) {
		return updateTarget{}, fmt.Errorf("--sha256 %q is not 64 lowercase hex characters (shasum -a 256 of the file at the URL)", sum)
	}
	return updateTarget{downloadURL: url, sha256: sum}, nil
}

// deviceOrders are the two orders update and rollback send: through the channel (channelOrders), or to a fake device
// in the tests.
type deviceOrders interface {
	info() (deviceFacts, error)
	// exec runs the line in the device's shell; an error when the order got no answer or the device refused it.
	exec(line string, timeoutS int) (output string, exitCode int, err error)
}

// deviceFacts is what update reads of the device's info (node/info.go).
type deviceFacts struct {
	OS          string  `json:"os"`
	Arch        *string `json:"arch"`
	NodeVersion string  `json:"node_version"`
}

// channelOrders sends the orders through the channel with the user's pass, as info and exec do.
type channelOrders struct {
	e      *env
	sender string
	device string
}

func (c channelOrders) info() (deviceFacts, error) {
	answer, err := ask(c.e.store, c.e.board, c.e.iss, c.sender, c.device, "info", map[string]any{}, infoPatience, c.e.out)
	if err != nil {
		return deviceFacts{}, err
	}
	if answer.Decision != "accepted" {
		return deviceFacts{}, fmt.Errorf("%s %s the order: %s", c.device, answer.Decision, answer.Reason)
	}
	var facts deviceFacts
	if err := json.Unmarshal([]byte(answer.Output), &facts); err != nil {
		return facts, fmt.Errorf("the info of %s is not the JSON of a node: %w", c.device, err)
	}
	return facts, nil
}

func (c channelOrders) exec(line string, timeoutS int) (string, int, error) {
	patience := time.Duration(timeoutS)*time.Second + execPatienceExtra
	answer, err := ask(c.e.store, c.e.board, c.e.iss, c.sender, c.device, "exec", map[string]any{"cmd": line, "timeout_s": timeoutS}, patience, c.e.out)
	if err != nil {
		return "", 0, err
	}
	if answer.Decision != "accepted" || answer.ExitCode == nil {
		return answer.Output, 0, fmt.Errorf("%s %s the order: %s", c.device, answer.Decision, answer.Reason)
	}
	return answer.Output, *answer.ExitCode, nil
}

// updater sends one device the orders of update or rollback and waits for the outcome.
type updater struct {
	device string
	orders deviceOrders
	wait   time.Duration // for the outcome, from the order that started the upgrade
	every  time.Duration // between two reads of the status
	out    *output
}

// onDevice is the device's OS as the release names it, and the paths of its install.
type onDevice struct {
	os    deviceOS
	files node.DeviceFiles
}

func (u updater) update(target updateTarget) error {
	facts, err := u.orders.info()
	if err != nil {
		return err
	}
	d, arch, err := releaseBinaryOf(facts)
	if err != nil {
		return fmt.Errorf("%s: %w", u.device, err)
	}
	files, err := node.DeviceFilesOf(d.goos)
	if err != nil {
		return err
	}
	url, sum := target.downloadURL, target.sha256
	if url == "" {
		url = releaseDownloads + target.version + "/" + d.asset(arch)
		if sum, err = fetchChecksum(url); err != nil {
			return fmt.Errorf("the sha256 of %s: %w", url, err)
		}
	}
	if d.name == "windows" && strings.Contains(url, "%") {
		return fmt.Errorf("the download URL %q holds %%, which cmd.exe on the device would read as a variable", url)
	}
	u.out.say("%s: %s %s, node %s; updating it from %s", u.device, d.name, arch, facts.NodeVersion, url)
	on := onDevice{os: d, files: files}
	if err := u.start(startScript(d.name, url, sum), updateStartTimeoutS); err != nil {
		return err
	}
	return u.waitForOutcome(on, target.version)
}

func (u updater) rollback() error {
	facts, err := u.orders.info()
	if err != nil {
		return err
	}
	d, err := deviceOSOf(facts.OS)
	if err != nil {
		return fmt.Errorf("%s: %w", u.device, err)
	}
	files, err := node.DeviceFilesOf(d.goos)
	if err != nil {
		return err
	}
	u.out.say("%s: %s, node %s; rolling back to the install before its last upgrade", u.device, d.name, facts.NodeVersion)
	on := onDevice{os: d, files: files}
	if err := u.start(rollbackScript(d.name, files), updateReadTimeoutS); err != nil {
		return err
	}
	return u.waitForOutcome(on, "")
}

// start sends the exec order that starts the upgrade, and says what the device printed.
func (u updater) start(line string, timeoutS int) error {
	output, code, err := u.orders.exec(line, timeoutS)
	if text := strings.TrimSpace(output); text != "" {
		u.out.say("%s: %s", u.device, text)
	}
	if err != nil {
		return fmt.Errorf("the order that starts the upgrade on %s: %w", u.device, err)
	}
	if code != 0 {
		return fmt.Errorf("%s did not start the upgrade (exit %d), and changed nothing", u.device, code)
	}
	return nil
}

// waitForOutcome reads the upgrade's status on the device until it says how the upgrade ended; on ok it waits until
// info says the version the device installed. want is the release tag update asked for, "" when the device's status
// says the version (a download URL, a rollback).
func (u updater) waitForOutcome(on onDevice, want string) error {
	said := ""
	for deadline := time.Now().Add(u.wait); ; time.Sleep(u.every) {
		status, err := u.readStatus(on)
		state := describeStatus(status, err)
		if err == nil {
			switch status.Status {
			case node.UpgradeOK:
				done, said, err := u.confirmOK(status, want)
				if err != nil || done {
					return err
				}
				state = said
			case node.UpgradeRolledBack:
				u.showLog(on)
				return fmt.Errorf("%s rolled back: %s", u.device, status.Detail)
			case node.UpgradeRollbackFailed:
				u.showLog(on)
				return fmt.Errorf("%s: the %s did not take, and the rollback failed too: %s", u.device, status.Action, status.Detail)
			}
		}
		if state != said {
			u.out.say("%s: %s", u.device, state)
			said = state
		}
		if !time.Now().Before(deadline) {
			u.showLog(on)
			return fmt.Errorf("%s: no outcome of the upgrade within %v; the last: %s", u.device, u.wait, state)
		}
	}
}

// confirmOK checks that an upgrade that says ok installed what was asked for and that info on the device says the
// same version; done is false, and said is what info said instead, while it does not yet.
func (u updater) confirmOK(status node.UpgradeStatus, want string) (done bool, said string, err error) {
	if want != "" && status.To != want {
		return false, "", fmt.Errorf("%s installed node %s, which is not %s: the release's binary says another version", u.device, status.To, want)
	}
	facts, err := u.orders.info()
	if err == nil && facts.NodeVersion == status.To {
		u.out.say("%s: %s ok: %s", u.device, status.Action, status.Detail)
		return true, "", nil
	}
	return false, fmt.Sprintf("the %s says ok, but info says %s", status.Action, describeInfo(facts, err)), nil
}

func (u updater) readStatus(on onDevice) (node.UpgradeStatus, error) {
	var status node.UpgradeStatus
	output, code, err := u.orders.exec(readScript(on.os.name, on.files.Status), updateReadTimeoutS)
	if err != nil {
		return status, err
	}
	if code != 0 {
		return status, fmt.Errorf("reading %s exited %d: %s", on.files.Status, code, strings.TrimSpace(output))
	}
	if err := json.Unmarshal([]byte(output), &status); err != nil {
		return status, fmt.Errorf("%s does not hold the status of an upgrade: %q", on.files.Status, output)
	}
	return status, nil
}

func describeStatus(status node.UpgradeStatus, err error) string {
	if err != nil {
		return "no status (the node may be restarting): " + err.Error()
	}
	from := ""
	if status.From != "" {
		from = " from node " + status.From
	}
	return fmt.Sprintf("%s%s to %s: %s", status.Action, from, status.To, status.Status)
}

func describeInfo(facts deviceFacts, err error) string {
	if err != nil {
		return err.Error()
	}
	return "node " + facts.NodeVersion
}

// showLog prints the last lines of the device's upgrade log.
func (u updater) showLog(on onDevice) {
	output, code, err := u.orders.exec(readScript(on.os.name, on.files.Log), updateReadTimeoutS)
	if err != nil || code != 0 {
		u.out.say("%s: the upgrade log %s cannot be read (exit %d, %v): %s", u.device, on.files.Log, code, err, strings.TrimSpace(output))
		return
	}
	lines := strings.Split(strings.TrimRight(output, "\r\n"), "\n")
	lines = lines[max(0, len(lines)-updateLogLines):]
	u.out.say("%s: the last %d lines of %s:", u.device, len(lines), on.files.Log)
	for _, line := range lines {
		u.out.say("  %s", strings.TrimRight(line, "\r"))
	}
}

// deviceOSOf is the release's OS of a device whose info says os: Go's name (darwin), or add's (macos).
func deviceOSOf(goos string) (deviceOS, error) {
	for _, d := range deviceOSes {
		if goos == d.goos || goos == d.name {
			return d, nil
		}
	}
	return deviceOS{}, fmt.Errorf("the device runs %q, an OS the release has no binary for", goos)
}

// releaseBinaryOf is the release's OS and arch of the binary for the device: its info's arch is what uname -m,
// %PROCESSOR_ARCHITECTURE% or Go calls it (aarch64 and arm64, x86_64 and amd64 are one arch each).
func releaseBinaryOf(facts deviceFacts) (deviceOS, string, error) {
	d, err := deviceOSOf(facts.OS)
	if err != nil {
		return d, "", err
	}
	if facts.Arch == nil {
		return d, "", errors.New("the device's info names no arch")
	}
	machine := *facts.Arch
	same := func(name string) bool { return strings.EqualFold(name, machine) }
	for _, arch := range d.archs {
		if same(arch.name) || slices.ContainsFunc(arch.machines, same) {
			return d, arch.name, nil
		}
	}
	return d, "", fmt.Errorf("the release has no %s binary for the arch %q, only for %s", d.name, machine, strings.Join(d.archNames(), ", "))
}

// startScript is the shell line of the exec order that starts an upgrade. It downloads the binary to a new temp file
// (mktemp: 0600 and root's; on Windows a random name in SYSTEM's %TEMP%), checks its sha256 before anything runs it,
// and runs its `upgrade --binary <the file> --detach`, which returns at once. The download stays in the temp
// directory. The URL sits in single quotes and holds nothing a shell reads differently there (downloadURL); on
// Windows the line is cmd.exe's (exec_windows.go), which hands PowerShell the script in double quotes, holding none.
func startScript(osName, url, sum string) string {
	if osName == "windows" {
		script := "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " +
			"[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; " +
			"$f=Join-Path $env:TEMP ('device-access-'+[guid]::NewGuid()+'.exe'); Invoke-WebRequest -UseBasicParsing '" + url + "' -OutFile $f; " +
			"if(([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($f))) -replace '-') -ne '" + sum + "')" +
			"{Remove-Item $f; throw 'device-access: the download of " + url + " does not match its sha256'}; " +
			"& $f upgrade --binary $f --detach; exit $LASTEXITCODE"
		return `powershell -NoProfile -NonInteractive -Command "` + script + `"`
	}
	checker := "sha256sum"
	if osName == "macos" {
		checker = "shasum -a 256"
	}
	return fmt.Sprintf(`f=$(mktemp) && curl -fsSLo "$f" '%s' && if echo "%s  $f" | %s -c - >/dev/null; then chmod +x "$f" && "$f" upgrade --binary "$f" --detach; `+
		`else echo "device-access: the download of %s does not match its sha256" >&2; rm -f "$f"; false; fi`, url, sum, checker, url)
}

// rollbackScript runs the installed binary's `upgrade --rollback --detach`. On Linux, after a rollback to the layout
// of 16b7710, there is no installed binary of this layout, and the one of 16b7710 has no upgrade: then it runs the
// copy the last upgrade ran from, which no restore touches. Windows has no earlier layout.
func rollbackScript(osName string, files node.DeviceFiles) string {
	if osName == "windows" {
		return `"` + files.Binary + `" upgrade --rollback --detach`
	}
	return fmt.Sprintf(`b='%s'; [ -x "$b" ] || b='%s'; "$b" upgrade --rollback --detach`, files.Binary, files.Supervisor)
}

// readScript prints a file of the upgrade with the shell's own command, which needs no device-access binary.
func readScript(osName, path string) string {
	if osName == "windows" {
		return `type "` + path + `"`
	}
	return "cat '" + path + "'"
}
