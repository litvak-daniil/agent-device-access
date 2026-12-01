package cli

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// TestTheReleaseNamesOneBinaryPerOSAndArch: the file names add downloads are the release's (release.yml builds them),
// and each OS's archs start with the one the two short lines download by default.
func TestTheReleaseNamesOneBinaryPerOSAndArch(t *testing.T) {
	var names []string
	for _, d := range deviceOSes {
		for _, arch := range d.archNames() {
			names = append(names, d.asset(arch))
		}
	}
	want := []string{
		"device-access-linux-arm64", "device-access-linux-amd64", "device-access-linux-armv7", "device-access-linux-armv6",
		"device-access-darwin-arm64", "device-access-darwin-amd64",
		"device-access-windows-amd64.exe", "device-access-windows-arm64.exe",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("the release's files %q, want %q", names, want)
	}
	windows, _ := findDeviceOS("windows")
	if got := releaseDownload(windows, "arm64"); got != "https://github.com/litvak-daniil/agent-device-access/releases/download/v0.9.0/device-access-windows-arm64.exe" {
		t.Fatalf("the download %s", got)
	}
	if _, err := findDeviceOS("darwin"); err == nil || err.Error() != `--os "darwin" is not one of linux, macos, windows` {
		t.Fatalf("--os darwin: %v", err)
	}
}

// The downloads and the invite of the golden lines below.
var (
	goldenOne  = []download{{url: "https://dl.example/device-access", sha256: strings.Repeat("ab", 32)}}
	goldenBlob = "eyJ2IjozfQ.c2ln"
)

func goldenRelease(t *testing.T, osName string) []download {
	t.Helper()
	target, err := findDeviceOS(osName)
	if err != nil {
		t.Fatal(err)
	}
	downloads, short := addOptions{os: target}.downloads()
	for i := range downloads {
		downloads[i].sha256 = strings.Repeat(fmt.Sprintf("%x", i+1), 64)
	}
	if short != downloads[0].url {
		t.Fatalf("the short lines download %s, not the first arch's %s", short, downloads[0].url)
	}
	return downloads
}

// TestTheOneLineOfEachOS: the lines add prints, whole. A single download (--download-url or --arch) is taken whatever
// the arch; the release's binaries are picked by `uname -m` or %PROCESSOR_ARCHITECTURE%, each with its own sha256.
func TestTheOneLineOfEachOS(t *testing.T) {
	const release = "https://github.com/litvak-daniil/agent-device-access/releases/download/v0.9.0/device-access-"
	ones, twos, threes, fours := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64)
	tail := `f=$(mktemp) && curl -fsSLo "$f" "$u" && echo "$s  $f" | %s -c - && chmod +x "$f" && printf '%%s\n' 'eyJ2IjozfQ.c2ln' | sudo "$f" join - && rm -f "$f"`
	powershell := `& { $ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; %s; ` +
		`$f=Join-Path $env:TEMP "device-access-$([guid]::NewGuid()).exe"; Invoke-WebRequest -UseBasicParsing $u -OutFile $f; ` +
		`if(([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($f))) -replace '-') -ne $s){Remove-Item $f; throw "device-access: the download of $u does not match its sha256"}; 'eyJ2IjozfQ.c2ln' | & $f join -; $code=$LASTEXITCODE; Remove-Item $f; if($code){throw "device-access: join exited $code"} }`
	for _, c := range []struct {
		os        string
		downloads []download
		want      string
	}{
		{"linux", goldenOne, `f=$(mktemp) && curl -fsSLo "$f" 'https://dl.example/device-access' && echo "` + goldenOne[0].sha256 + `  $f" | sha256sum -c - && chmod +x "$f" && printf '%s\n' 'eyJ2IjozfQ.c2ln' | sudo "$f" join - && rm -f "$f"`},
		{"macos", goldenOne, `f=$(mktemp) && curl -fsSLo "$f" 'https://dl.example/device-access' && echo "` + goldenOne[0].sha256 + `  $f" | shasum -a 256 -c - && chmod +x "$f" && printf '%s\n' 'eyJ2IjozfQ.c2ln' | sudo "$f" join - && rm -f "$f"`},
		{"windows", goldenOne, fmt.Sprintf(powershell, "$u='https://dl.example/device-access'; $s='"+goldenOne[0].sha256+"'")},
		{"linux", goldenRelease(t, "linux"), `case $(uname -m) in ` +
			`aarch64) u='` + release + `linux-arm64' s=` + ones + `;; ` +
			`x86_64) u='` + release + `linux-amd64' s=` + twos + `;; ` +
			`armv7l|armv8l) u='` + release + `linux-armv7' s=` + threes + `;; ` +
			`armv6l) u='` + release + `linux-armv6' s=` + fours + `;; ` +
			`*) echo "device-access: the release has no binary for $(uname -m)" >&2; false;; esac && ` + fmt.Sprintf(tail, "sha256sum")},
		{"macos", goldenRelease(t, "macos"), `case $(uname -m) in ` +
			`arm64) u='` + release + `darwin-arm64' s=` + ones + `;; ` +
			`x86_64) u='` + release + `darwin-amd64' s=` + twos + `;; ` +
			`*) echo "device-access: the release has no binary for $(uname -m)" >&2; false;; esac && ` + fmt.Sprintf(tail, "shasum -a 256")},
		{"windows", goldenRelease(t, "windows"), fmt.Sprintf(powershell,
			`$u,$s=(@{AMD64=@('`+release+`windows-amd64.exe','`+ones+`');ARM64=@('`+release+`windows-arm64.exe','`+twos+`')})[$env:PROCESSOR_ARCHITECTURE]; `+
				`if(-not $u){throw "device-access: the release has no binary for $env:PROCESSOR_ARCHITECTURE"}`)},
	} {
		if got := oneLine(c.os, c.downloads, goldenBlob); got != c.want {
			t.Errorf("%s with %d downloads:\n got %s\nwant %s", c.os, len(c.downloads), got, c.want)
		}
	}
	for _, c := range []struct {
		os, gateways string
		want         [2]string
	}{
		{"linux", "", [2]string{"curl -fLo d https://dl.example/d", "chmod +x d && printf %s K7QM-3XRA-9TPW | sudo ./d join"}},
		{"macos", "", [2]string{"curl -fLo d https://dl.example/d", "chmod +x d && printf %s K7QM-3XRA-9TPW | sudo ./d join"}},
		{"windows", "", [2]string{"cd $env:TEMP; curl.exe -fLo d.exe https://dl.example/d", `'K7QM-3XRA-9TPW' | .\d.exe join`}},
		{"linux", "https://g1,https://g2", [2]string{"curl -fLo d https://dl.example/d", "chmod +x d && printf %s K7QM-3XRA-9TPW | sudo ./d join --gateways https://g1,https://g2"}},
		// PowerShell would pass an unquoted https://g1,https://g2 as two arguments.
		{"windows", "https://g1,https://g2", [2]string{"cd $env:TEMP; curl.exe -fLo d.exe https://dl.example/d", `'K7QM-3XRA-9TPW' | .\d.exe join --gateways 'https://g1,https://g2'`}},
	} {
		if got := shortLines(c.os, "https://dl.example/d", "K7QM-3XRA-9TPW", c.gateways); got != c.want {
			t.Errorf("%s short lines %q, want %q", c.os, got, c.want)
		}
	}
}

// handlerTransport answers every request with handler, with no network: the release's https://github.com URLs land
// on the test's release.
type handlerTransport struct{ handler http.Handler }

func (h handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	h.handler.ServeHTTP(recorder, r)
	return recorder.Result(), nil
}

// fakeGitHubRelease serves <file>.sha256 of every binary of the release but the missing ones, each sha256 being the
// file's name repeated to 64 hex digits by sumOf, through a 302 to the asset host as GitHub does.
func fakeGitHubRelease(t *testing.T, missing ...string) {
	t.Helper()
	before := checksumTransport
	checksumTransport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name, ok := strings.CutPrefix(r.URL.Path, "/assets/"); ok {
			fmt.Fprintf(w, "%s  %s\n", sumOf(name), name)
			return
		}
		name, ok := strings.CutPrefix(r.URL.Path, "/litvak-daniil/agent-device-access/releases/download/"+ReleaseTag+"/")
		name, sha := strings.CutSuffix(name, ".sha256")
		if !ok || !sha || slices.Contains(missing, name) || r.URL.Host != "github.com" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/assets/"+name, http.StatusFound)
	})}
	t.Cleanup(func() { checksumTransport = before })
}

func sumOf(name string) string { return fmt.Sprintf("%x", []byte(name+strings.Repeat("-", 32)))[:64] }

// TestAddPrintsTheLinesForTheDevicesOS: without --arch or --download-url, add reads the sha256 of every binary of the
// release for --os and prints the one line that picks among them, then the two short lines of the OS for its first
// arch; the device joins and add exits 0.
func TestAddPrintsTheLinesForTheDevicesOS(t *testing.T) {
	for _, c := range []struct {
		os, head, tail, paste, short string
		shortLines                   []string
	}{
		{"linux", "case $(uname -m) in aarch64) ", `' | sudo "$f" join - && rm -f "$f"`,
			"on jetson-1, paste this one line (it needs curl, sha256sum and sudo):",
			"or type these two short lines by hand (they need curl and sudo; they do not check the download; they download the arm64 binary: add --arch amd64|armv7|armv6 prints them for another):",
			[]string{"curl -fLo d " + ReleaseURL + "device-access-linux-arm64", "chmod +x d && printf %s "}},
		{"macos", "case $(uname -m) in arm64) ", `' | sudo "$f" join - && rm -f "$f"`,
			"on jetson-1, in Terminal, as a user who may sudo, paste this one line (it needs curl, shasum and sudo, which macOS has):",
			"or type these two short lines by hand (they need curl and sudo; they do not check the download; they download the arm64 binary: add --arch amd64 prints them for another):",
			[]string{"curl -fLo d " + ReleaseURL + "device-access-darwin-arm64", "chmod +x d && printf %s "}},
		{"windows", "& { $ErrorActionPreference='Stop'; ", `' | & $f join -; $code=$LASTEXITCODE; Remove-Item $f; if($code){throw "device-access: join exited $code"} }`,
			"on jetson-1, in PowerShell run as Administrator, paste this one line:",
			"or type these two short lines by hand in PowerShell run as Administrator (they do not check the download; they download the amd64 binary: add --arch arm64 prints them for another):",
			[]string{"cd $env:TEMP; curl.exe -fLo d.exe " + ReleaseURL + "device-access-windows-amd64.exe", `'`}},
	} {
		t.Run(c.os, func(t *testing.T) {
			fakeGitHubRelease(t)
			code, lines, stderr := addAndJoin(t, "--os", c.os, "--wait", "1m")
			t.Logf("add printed on stdout:\n%s\nand on stderr:\n%s", strings.Join(lines, "\n"), stderr)
			if code != 0 || len(lines) != 3 || !strings.Contains(stderr, "jetson-1 is ready") {
				t.Fatalf("add exit %d: %q %s", code, lines, stderr)
			}
			if !strings.HasPrefix(lines[0], c.head) || !strings.HasSuffix(lines[0], c.tail) {
				t.Fatalf("the one line %q", lines[0])
			}
			target, _ := findDeviceOS(c.os)
			for _, arch := range target.archNames() {
				asset := target.asset(arch)
				if !strings.Contains(lines[0], ReleaseURL+asset) || !strings.Contains(lines[0], sumOf(asset)) {
					t.Errorf("the one line lacks %s or its sha256", asset)
				}
			}
			blob := lines[0][strings.LastIndex(lines[0][:len(lines[0])-len(c.tail)], "'")+1 : len(lines[0])-len(c.tail)]
			var invite wire.Invite
			if err := wire.Peek(blob, &invite); err != nil || invite.Name != "jetson-1" {
				t.Fatalf("the one line carries no invite for jetson-1: %q %v", blob, err)
			}
			if lines[1] != c.shortLines[0] || !strings.HasPrefix(lines[2], c.shortLines[1]) {
				t.Fatalf("the short lines %q", lines[1:])
			}
			if !strings.Contains(stderr, c.paste) || !strings.Contains(stderr, c.short) {
				t.Fatalf("add said %q", stderr)
			}
		})
	}
}

// TestAddWithoutEveryReleaseSha256PrintsOnlyTheShortLines: when the release lacks the sha256 of one of the OS's
// binaries, there is no one line (it would pick a binary it cannot check); add names the file and goes on with the
// two short lines.
func TestAddWithoutEveryReleaseSha256PrintsOnlyTheShortLines(t *testing.T) {
	fakeGitHubRelease(t, "device-access-linux-armv6")
	code, lines, stderr := addAndJoin(t, "--wait", "1m")
	if code != 0 || len(lines) != 2 || lines[0] != "curl -fLo d "+ReleaseURL+"device-access-linux-arm64" {
		t.Fatalf("add exit %d: %q %s", code, lines, stderr)
	}
	if !strings.Contains(stderr, "no one line to paste: "+ReleaseURL+"device-access-linux-armv6.sha256 answered 404 Not Found") {
		t.Fatalf("add said %q", stderr)
	}
}

// TestAddWithArchTakesOneBinaryOfTheRelease: --arch names one binary, whose sha256 the line checks whatever the
// device's arch; --sha256 goes with it or with --download-url only.
func TestAddWithArchTakesOneBinaryOfTheRelease(t *testing.T) {
	fakeGitHubRelease(t)
	code, lines, stderr := addAndJoin(t, "--os", "windows", "--arch", "arm64", "--wait", "1m")
	asset := "device-access-windows-arm64.exe"
	want := "$u='" + ReleaseURL + asset + "'; $s='" + sumOf(asset) + "'; $f="
	if code != 0 || len(lines) != 3 || !strings.Contains(lines[0], want) || lines[1] != "cd $env:TEMP; curl.exe -fLo d.exe "+ReleaseURL+asset {
		t.Fatalf("add --arch arm64 exit %d: %q %s", code, lines, stderr)
	}
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"--os", "bsd"}, `--os "bsd" is not one of linux, macos, windows`},
		{[]string{"--os", "macos", "--arch", "armv7"}, `--arch "armv7" is not one of the release's for macos: arm64, amd64`},
		{[]string{"--sha256", strings.Repeat("ab", 32)}, "--sha256 is the sha256 of one file: give it with --arch or --download-url"},
		{[]string{"--arch", "amd64", "--download-url", "https://dl.example/d"}, "give --arch or --download-url, not both"},
	} {
		code, stdout, stderr := runMain(append([]string{"add", "jetson-2"}, c.args...)...)
		if code != 1 || stdout != "" || !strings.Contains(stderr, c.says) {
			t.Errorf("add %v: exit %d %q %s", c.args, code, stdout, stderr)
		}
	}
}

// fakeJoinEnv names the file where the test binary, run as the device's binary by the one line, writes its arguments
// and its stdin; fakeJoin is that run. It takes what join takes: Windows PowerShell 5.1 pipes the invite with a byte
// order mark before it and CRLF after it, and join drops whitespace and U+FEFF at both ends (node/install.go,
// trimPasted, the same rule as here). It exits 0 only for `join -` with exactly goldenBlob left after that, and 5
// otherwise, so that the line fails as it would with the real join.
const fakeJoinEnv = "DEVICE_ACCESS_TEST_FAKE_JOIN"

func fakeJoin(out string) int {
	stdin, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 3
	}
	if err := os.WriteFile(out, append([]byte(strings.Join(os.Args[1:], " ")+"\n"), stdin...), 0o600); err != nil {
		return 4
	}
	trimmed := strings.TrimFunc(string(stdin), func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
	if strings.Join(os.Args[1:], " ") != "join -" || trimmed != goldenBlob {
		return 5
	}
	return 0
}

// TestJoinTakesTheCodeAsAnArgumentOrFromStdin: join with no invite or code reads it from stdin (parseJoin returns
// "" for it), so that the short lines need no code in the arguments, where every local user reads it; the argument
// and "-" work as before, and anything else after them is a usage error.
func TestJoinTakesTheCodeAsAnArgumentOrFromStdin(t *testing.T) {
	gateways := strings.Join(wire.PublicGateways, ",")
	for _, c := range []struct {
		args             []string
		invite, gateways string
		usage            bool
	}{
		{[]string{}, "", gateways, false},
		{[]string{"--gateways", "https://g1,https://g2"}, "", "https://g1,https://g2", false},
		{[]string{"K7QM-3XRA-9TPW"}, "K7QM-3XRA-9TPW", gateways, false},
		{[]string{"-"}, "-", gateways, false},
		{[]string{"K7QM-3XRA-9TPW", "--gateways", "https://g1"}, "K7QM-3XRA-9TPW", "https://g1", false},
		{[]string{"--nope"}, "", "", true},
		{[]string{"K7QM-3XRA-9TPW", "now"}, "", "", true},
	} {
		invite, list, err := parseJoin(c.args)
		if (err != nil) != c.usage || invite != c.invite || list != c.gateways {
			t.Errorf("parseJoin(%q) = %q, %q, %v", c.args, invite, list, err)
		}
	}
}

// TestJoinReadsAPipedCodeFromStdin: a stdin that is a pipe is not asked for the code: join reads it as "-" does.
func TestJoinReadsAPipedCodeFromStdin(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	was := os.Stdin
	os.Stdin = reader
	defer func() { os.Stdin = was }()
	var stderr bytes.Buffer
	invite, err := inviteFromStdin(&output{stdout: io.Discard, stderr: &stderr})
	if err != nil || invite != "-" || stderr.Len() != 0 {
		t.Fatalf("inviteFromStdin on a pipe: %q %v, asked %q", invite, err, stderr.String())
	}
}
