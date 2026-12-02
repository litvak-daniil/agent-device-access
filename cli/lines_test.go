package cli

import (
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
	if got := releaseDownload(windows, "arm64"); got != "https://github.com/litvak-daniil/agent-device-access/releases/download/"+ReleaseTag+"/device-access-windows-arm64.exe" {
		t.Fatalf("the download %s", got)
	}
	if _, err := findDeviceOS("darwin"); err == nil || err.Error() != `--os "darwin" is not one of linux, macos, windows` {
		t.Fatalf("--os darwin: %v", err)
	}
}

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
	downloads := addOptions{os: target}.downloads()
	for i := range downloads {
		downloads[i].sha256 = strings.Repeat(fmt.Sprintf("%x", i+1), 64)
	}
	return downloads
}

func TestTheOneLineOfEachOS(t *testing.T) {
	const release = "https://github.com/litvak-daniil/agent-device-access/releases/download/" + ReleaseTag + "/device-access-"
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
}

type handlerTransport struct{ handler http.Handler }

func (h handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	h.handler.ServeHTTP(recorder, r)
	return recorder.Result(), nil
}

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

func TestAddPrintsTheOneLineForTheDevicesOS(t *testing.T) {
	for _, c := range []struct{ os, head, tail, paste string }{
		{"linux", "case $(uname -m) in aarch64) ", `' | sudo "$f" join - && rm -f "$f"`,
			"on jetson-1, in a terminal, as a user who may sudo, paste this line (it needs curl and sha256sum):"},
		{"macos", "case $(uname -m) in arm64) ", `' | sudo "$f" join - && rm -f "$f"`,
			"on jetson-1, in Terminal, as a user who may sudo, paste this line:"},
		{"windows", "& { $ErrorActionPreference='Stop'; ", `' | & $f join -; $code=$LASTEXITCODE; Remove-Item $f; if($code){throw "device-access: join exited $code"} }`,
			"on jetson-1, in PowerShell run as Administrator, paste this line:"},
	} {
		t.Run(c.os, func(t *testing.T) {
			fakeGitHubRelease(t)
			code, lines, stderr := addAndJoin(t, "--os", c.os, "--wait", "1m")
			t.Logf("add printed on stdout:\n%s\nand on stderr:\n%s", strings.Join(lines, "\n"), stderr)
			if code != 0 || len(lines) != 1 || !strings.Contains(stderr, "jetson-1 is ready") {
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
			if !strings.Contains(stderr, c.paste) {
				t.Fatalf("add said %q", stderr)
			}
		})
	}
}

func TestAddWithoutEveryReleaseSha256PrintsNoLine(t *testing.T) {
	fakeGitHubRelease(t, "device-access-linux-armv6")
	code, lines, stderr := addAndJoin(t, "--wait", "1m")
	if code != 1 || len(lines) != 1 || lines[0] != "" {
		t.Fatalf("add exit %d: %q %s", code, lines, stderr)
	}
	if !strings.Contains(stderr, "add prints no line without the download's sha256: "+ReleaseURL+"device-access-linux-armv6.sha256 answered 404 Not Found; give --sha256") {
		t.Fatalf("add said %q", stderr)
	}
}

func TestAddWithArchTakesOneBinaryOfTheRelease(t *testing.T) {
	fakeGitHubRelease(t)
	code, lines, stderr := addAndJoin(t, "--os", "windows", "--arch", "arm64", "--wait", "1m")
	asset := "device-access-windows-arm64.exe"
	want := "$u='" + ReleaseURL + asset + "'; $s='" + sumOf(asset) + "'; $f="
	if code != 0 || len(lines) != 1 || !strings.Contains(lines[0], want) {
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
		{[]string{"--wait", "25h"}, "--wait 25 hours is longer than an invite may live, 1 day"},
	} {
		code, stdout, stderr := runMain(append([]string{"add", "jetson-2"}, c.args...)...)
		if code != 1 || stdout != "" || !strings.Contains(stderr, c.says) {
			t.Errorf("add %v: exit %d %q %s", c.args, code, stdout, stderr)
		}
	}
}

// fakeJoinEnv makes the test binary play the device's join: exit 0 only for join - with goldenBlob on stdin, else 5.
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
