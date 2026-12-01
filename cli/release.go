package cli

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
)

// ReleaseTag is the release of this repository whose binaries add names by default; docs/release.md and
// .github/workflows/release.yml build them with node.Version set to the same tag.
const ReleaseTag = "v0.8.0"

// ReleaseURL is where that release's files are served, each with <file>.sha256 beside it in the format of sha256sum
// (deviceOSes names the files). GitHub answers a release download with a 302 to its asset host.
const ReleaseURL = releaseDownloads + ReleaseTag + "/"

// releaseDownloads is where each release of this repository serves its files, under its tag.
const releaseDownloads = "https://github.com/litvak-daniil/agent-device-access/releases/download/"

// deviceOS is an OS a device runs, as add's --os names it: the OS in the release's file names, and the archs the
// release has a binary of, the first being the one the two short lines download when add is given no --arch.
type deviceOS struct {
	name  string // --os
	goos  string // in the file name
	archs []deviceArch
}

// deviceArch is an arch of the release, and what the device reports for it: `uname -m` on Linux and macOS,
// %PROCESSOR_ARCHITECTURE% on Windows. The one line picks its binary by it.
type deviceArch struct {
	name     string // in the file name
	machines []string
}

// deviceOSes are the OSes a device runs and the release's binaries for each: device-access-<goos>-<arch>, with .exe
// on Windows (docs/release.md builds them). armv8l is a 32-bit userland on a 64-bit ARM CPU, which runs armv7.
var deviceOSes = []deviceOS{
	{name: "linux", goos: "linux", archs: []deviceArch{
		{"arm64", []string{"aarch64"}}, {"amd64", []string{"x86_64"}}, {"armv7", []string{"armv7l", "armv8l"}}, {"armv6", []string{"armv6l"}},
	}},
	{name: "macos", goos: "darwin", archs: []deviceArch{{"arm64", []string{"arm64"}}, {"amd64", []string{"x86_64"}}}},
	{name: "windows", goos: "windows", archs: []deviceArch{{"amd64", []string{"AMD64"}}, {"arm64", []string{"ARM64"}}}},
}

// findDeviceOS is the deviceOS of --os.
func findDeviceOS(name string) (deviceOS, error) {
	names := make([]string, 0, len(deviceOSes))
	for _, d := range deviceOSes {
		if d.name == name {
			return d, nil
		}
		names = append(names, d.name)
	}
	return deviceOS{}, fmt.Errorf("--os %q is not one of %s", name, strings.Join(names, ", "))
}

// archNames are the release's archs for the OS, the short lines' default first.
func (d deviceOS) archNames() []string {
	names := make([]string, 0, len(d.archs))
	for _, arch := range d.archs {
		names = append(names, arch.name)
	}
	return names
}

// asset is the release's file name of the binary for the arch.
func (d deviceOS) asset(arch string) string {
	name := "device-access-" + d.goos + "-" + arch
	if d.goos == "windows" {
		name += ".exe"
	}
	return name
}

// releaseDownload is the release's URL of the binary for the OS and arch.
func releaseDownload(d deviceOS, arch string) string { return ReleaseURL + d.asset(arch) }

const (
	// checksumTimeout bounds the whole fetch of a checksum: every redirect and the body.
	checksumTimeout = 30 * time.Second
	// checksumMaxRedirects: a GitHub release download takes one, to the asset host.
	checksumMaxRedirects = 5
	// checksumMaxBytes bounds what is read of a checksum file: its line is 64 hex characters, two more and the name.
	checksumMaxBytes = 512
)

// checksumTransport carries the fetch of a checksum; the tests serve their release over TLS of their own.
var checksumTransport http.RoundTripper = http.DefaultTransport

// checksumLine is one line of sha256sum's output: the hex, a space, then a space (text mode) or * (binary mode) and
// the file's name. shasum -a 256 on macOS writes the same.
var checksumLine = regexp.MustCompile(`^([0-9a-f]{64}) [ *](.+)$`)

// fetchChecksum reads the download's sha256 from <download URL>.sha256: the line there that names the download's file.
//
// The calls to a gateway, a relay or the issuer follow no redirect (wire.NoRedirectHTTP, CONTRACT.md E26): their
// answers are acted on, by a root process on the device or by the CLI holding a session. This one GET follows up to
// checksumMaxRedirects, each to https only, because a GitHub release download answers 302 to its asset host. It
// carries no secret, and what it reads is acted on nowhere on the Mac: it is a checksum that goes into the line, and
// the device checks the download against it before anything runs. https at every hop keeps whoever is on the
// network path from answering it.
func fetchChecksum(downloadURL string) (string, error) {
	if !strings.HasPrefix(downloadURL, "https://") {
		return "", errors.New("the download URL is not https, and add reads a sha256 over https only")
	}
	parsed, err := url.Parse(downloadURL)
	if err != nil {
		return "", err
	}
	if parsed.Path == "" || strings.HasSuffix(parsed.Path, "/") {
		return "", errors.New("the download URL names no file")
	}
	checksumURL := downloadURL + ".sha256"
	client := &http.Client{Transport: checksumTransport, Timeout: checksumTimeout, CheckRedirect: httpsRedirects}
	response, err := client.Get(checksumURL)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %s", checksumURL, response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, checksumMaxBytes+1))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", checksumURL, err)
	}
	if len(body) > checksumMaxBytes {
		return "", fmt.Errorf("%s holds more than %d bytes, not the line of sha256sum", checksumURL, checksumMaxBytes)
	}
	sum, err := parseChecksum(string(body), path.Base(parsed.Path))
	if err != nil {
		return "", fmt.Errorf("%s %w", checksumURL, err)
	}
	return sum, nil
}

// httpsRedirects lets the checksum's GET follow at most checksumMaxRedirects redirects, each to an https URL.
func httpsRedirects(next *http.Request, via []*http.Request) error {
	if len(via) > checksumMaxRedirects {
		return fmt.Errorf("more than %d redirects", checksumMaxRedirects)
	}
	if next.URL.Scheme != "https" {
		return fmt.Errorf("a redirect to %s, which is not https", next.URL.Redacted())
	}
	return nil
}

// parseChecksum is the sha256 of the line of sha256sum's output that names the file; lines that name it with two
// different sums are a failure.
func parseChecksum(text, name string) (string, error) {
	sum := ""
	for _, line := range strings.Split(text, "\n") {
		match := checksumLine.FindStringSubmatch(strings.TrimSuffix(line, "\r"))
		if match == nil || match[2] != name {
			continue
		}
		if sum != "" && sum != match[1] {
			return "", fmt.Errorf("names %s with two different sha256", name)
		}
		sum = match[1]
	}
	if sum == "" {
		return "", fmt.Errorf("holds no sha256sum line for %s (\"<64 lowercase hex>  %s\")", name, name)
	}
	return sum, nil
}
