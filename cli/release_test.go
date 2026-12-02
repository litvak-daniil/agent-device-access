package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/litvak-daniil/agent-device-access/wire"
)

const testReleaseSHA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

// TestMain keeps the tests off the network; with fakeJoinEnv set, the test binary plays the device's device-access.
func TestMain(m *testing.M) {
	if out := os.Getenv(fakeJoinEnv); out != "" {
		os.Exit(fakeJoin(out))
	}
	checksumTransport = offline{}
	os.Exit(m.Run())
}

type offline struct{}

func (offline) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("the tests reach no network (%s)", r.URL)
}

func serveRelease(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	before := checksumTransport
	checksumTransport = server.Client().Transport
	t.Cleanup(func() { checksumTransport = before })
	return server.URL
}

func githubRelease(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/download/" + ReleaseTag + "/device-access-linux-arm64.sha256":
			http.Redirect(w, r, "/assets/7?signature=x", http.StatusFound)
		case "/assets/7":
			fmt.Fprint(w, body)
		default:
			http.NotFound(w, r)
		}
	}
}

func addAndJoin(t *testing.T, args ...string) (int, []string, string) {
	t.Helper()
	f, store := newIssuerTest(t)
	f.loggedIn(t, store)
	f.with(func() { f.joinOnSign = true })
	code, stdout, stderr := runMain(append([]string{"add", "jetson-1"}, args...)...)
	return code, strings.Split(strings.TrimSuffix(stdout, "\n"), "\n"), stderr
}

func TestAddPrintsTheOneLineFirstWithTheSha256OfTheRelease(t *testing.T) {
	url := serveRelease(t, githubRelease(testReleaseSHA+"  device-access-linux-arm64\n")) + "/download/" + ReleaseTag + "/device-access-linux-arm64"
	code, lines, stderr := addAndJoin(t, "--download-url", url, "--wait", "1m")
	t.Logf("add printed on stdout:\n%s\nand on stderr:\n%s", strings.Join(lines, "\n"), stderr)
	if code != 0 || len(lines) != 3 || !strings.Contains(stderr, "jetson-1 is ready") {
		t.Fatalf("add exit %d: %q %s", code, lines, stderr)
	}
	head := fmt.Sprintf(`f=$(mktemp) && curl -fsSLo "$f" '%s' && echo "%s  $f" | sha256sum -c - && chmod +x "$f" && printf '%%s\n' '`, url, testReleaseSHA)
	blob, headFound := strings.CutPrefix(lines[0], head)
	blob, tailFound := strings.CutSuffix(blob, `' | sudo "$f" join - && rm -f "$f"`)
	var invite wire.Invite
	if !headFound || !tailFound || wire.Peek(blob, &invite) != nil || invite.Name != "jetson-1" {
		t.Fatalf("the first line is not the one line with the release's sha256 and the invite: %q", lines[0])
	}
	if lines[1] != "curl -fLo d "+url || !strings.HasPrefix(lines[2], "chmod +x d && printf %s ") {
		t.Fatalf("the two short lines do not follow it: %q", lines[1:])
	}
	paste := strings.Index(stderr, "on jetson-1, in a terminal, as a user who may sudo, paste this line (it needs curl and sha256sum):")
	byHand := strings.Index(stderr, "no copy-paste there? type these two lines instead (they do not check the download):")
	if paste < 0 || byHand < paste || strings.Contains(stderr, "no one line to paste") {
		t.Fatalf("add said %q", stderr)
	}
}

func TestAddWithoutTheReleasesSha256PrintsTheTwoShortLinesAndSaysWhy(t *testing.T) {
	var reached atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		fmt.Fprintf(w, "%s  device-access-linux-arm64\n", testReleaseSHA)
	}))
	defer plain.Close()
	noLine := "holds no sha256sum line for device-access-linux-arm64"
	for _, c := range []struct {
		name    string
		release http.HandlerFunc
		says    string
	}{
		{"missing", http.NotFound, "device-access-linux-arm64.sha256 answered 404 Not Found"},
		{"another file", githubRelease(testReleaseSHA + "  device-access-linux-amd64\n"), noLine},
		{"a path", githubRelease(testReleaseSHA + "  dist/device-access-linux-arm64\n"), noLine},
		{"short hex", githubRelease(testReleaseSHA[1:] + "  device-access-linux-arm64\n"), noLine},
		{"upper case", githubRelease(strings.ToUpper(testReleaseSHA) + "  device-access-linux-arm64\n"), noLine},
		{"an HTML page", githubRelease("<html><body>Not Found</body></html>\n"), noLine},
		{"too long", githubRelease(testReleaseSHA + "  device-access-linux-arm64\n" + strings.Repeat("#", 512)), "holds more than 512 bytes"},
		{"a redirect to http", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
		}, "a redirect to " + plain.URL + "/download/" + ReleaseTag + "/device-access-linux-arm64.sha256, which is not https"},
		{"a redirect loop", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
		}, "more than 5 redirects"},
	} {
		t.Run(c.name, func(t *testing.T) {
			url := serveRelease(t, c.release) + "/download/" + ReleaseTag + "/device-access-linux-arm64"
			code, lines, stderr := addAndJoin(t, "--download-url", url, "--wait", "1m")
			t.Logf("add said first: %s", strings.SplitN(stderr, "\n", 2)[0])
			if code != 0 || !strings.Contains(stderr, "jetson-1 is ready") {
				t.Fatalf("add exit %d: %s", code, stderr)
			}
			if len(lines) != 2 || lines[0] != "curl -fLo d "+url || !strings.HasPrefix(lines[1], "chmod +x d && printf %s ") {
				t.Fatalf("add printed %q", lines)
			}
			if !strings.Contains(stderr, "no one line to paste: ") || !strings.Contains(stderr, c.says) || !strings.Contains(stderr, "on jetson-1, type these two lines") {
				t.Fatalf("add said %q", stderr)
			}
		})
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the http target of the redirect was called %d times", n)
	}
}

func TestParseChecksumTakesTheLineOfTheFile(t *testing.T) {
	other := strings.Repeat("0", 64)
	for _, c := range []struct{ text, want string }{
		{testReleaseSHA + "  device-access-linux-arm64\n", testReleaseSHA},
		{testReleaseSHA + " *device-access-linux-arm64\n", testReleaseSHA},
		{testReleaseSHA + "  device-access-linux-arm64", testReleaseSHA},
		{testReleaseSHA + "  device-access-linux-arm64\r\n", testReleaseSHA},
		{other + "  device-access-linux-amd64\n" + testReleaseSHA + "  device-access-linux-arm64\n", testReleaseSHA},
		{testReleaseSHA + "  device-access-linux-arm64\n" + testReleaseSHA + "  device-access-linux-arm64\n", testReleaseSHA},
		{testReleaseSHA + "  device-access-linux-arm64\n" + other + "  device-access-linux-arm64\n", ""},
		{testReleaseSHA + "  device-access-linux-arm64.sha256\n", ""},
		{testReleaseSHA + "\tdevice-access-linux-arm64\n", ""},
		{"", ""},
	} {
		got, err := parseChecksum(c.text, "device-access-linux-arm64")
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%q: %q, %v", c.text, got, err)
		}
	}
}

func TestAddFetchesNoChecksumGivenSha256OrAnHTTPDownload(t *testing.T) {
	var reached atomic.Int32
	count := func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		http.NotFound(w, r)
	}
	host := serveRelease(t, count)
	plain := httptest.NewServer(http.HandlerFunc(count))
	defer plain.Close()
	given := strings.Repeat("ab", 32)
	code, lines, stderr := addAndJoin(t, "--download-url", host+"/device-access-linux-arm64", "--sha256", given, "--wait", "1m")
	if code != 0 || len(lines) != 3 || !strings.Contains(lines[0], `echo "`+given+`  $f"`) || strings.Contains(stderr, "no one line to paste") {
		t.Fatalf("add --sha256 exit %d: %q %s", code, lines, stderr)
	}
	code, lines, stderr = addAndJoin(t, "--download-url", plain.URL+"/device-access-linux-arm64", "--wait", "1m")
	if code != 0 || len(lines) != 2 || !strings.HasPrefix(lines[0], "curl -fLo d http://") ||
		!strings.Contains(stderr, "no one line to paste: the download URL is not https, and add reads a sha256 over https only") {
		t.Fatalf("add of an http download exit %d: %q %s", code, lines, stderr)
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the release host was called %d times", n)
	}
}
