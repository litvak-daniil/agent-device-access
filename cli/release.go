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

// ReleaseTag is the release whose binaries add names by default; the release workflow sets node.Version to it.
const ReleaseTag = "v0.12.0"

// ReleaseURL serves each file with <file>.sha256 beside it; GitHub answers a download with a 302 to its asset host.
const ReleaseURL = releaseDownloads + ReleaseTag + "/"

const releaseDownloads = "https://github.com/litvak-daniil/agent-device-access/releases/download/"

// deviceOS: the one line add prints picks among archs by what the device reports.
type deviceOS struct {
	name  string
	goos  string
	archs []deviceArch
}

// machines are what uname -m (Linux, macOS) or %PROCESSOR_ARCHITECTURE% (Windows) reports for the arch.
type deviceArch struct {
	name     string
	machines []string
}

// armv8l is a 32-bit userland on a 64-bit ARM CPU, which runs armv7.
var deviceOSes = []deviceOS{
	{name: "linux", goos: "linux", archs: []deviceArch{
		{"arm64", []string{"aarch64"}}, {"amd64", []string{"x86_64"}}, {"armv7", []string{"armv7l", "armv8l"}}, {"armv6", []string{"armv6l"}},
	}},
	{name: "macos", goos: "darwin", archs: []deviceArch{{"arm64", []string{"arm64"}}, {"amd64", []string{"x86_64"}}}},
	{name: "windows", goos: "windows", archs: []deviceArch{{"amd64", []string{"AMD64"}}, {"arm64", []string{"ARM64"}}}},
}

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

func (d deviceOS) archNames() []string {
	names := make([]string, 0, len(d.archs))
	for _, arch := range d.archs {
		names = append(names, arch.name)
	}
	return names
}

func (d deviceOS) asset(arch string) string {
	name := "device-access-" + d.goos + "-" + arch
	if d.goos == "windows" {
		name += ".exe"
	}
	return name
}

func releaseDownload(d deviceOS, arch string) string { return ReleaseURL + d.asset(arch) }

// downloads is one file for --download-url or --arch; else every arch of the release, which the line picks by the
// device's machine.
func (d deviceOS) downloads(arch, url, sum string) []download {
	if url != "" {
		return []download{{url: url, sha256: sum}}
	}
	if arch != "" {
		return []download{{url: releaseDownload(d, arch), sha256: sum}}
	}
	all := make([]download, 0, len(d.archs))
	for _, a := range d.archs {
		all = append(all, download{url: releaseDownload(d, a.name), machines: a.machines})
	}
	return all
}

// readChecksums fills each missing sha256 from the release's <file>.sha256.
func readChecksums(downloads []download) error {
	for i := range downloads {
		if downloads[i].sha256 != "" {
			continue
		}
		sum, err := fetchChecksum(downloads[i].url)
		if err != nil {
			return err
		}
		downloads[i].sha256 = sum
	}
	return nil
}

const (
	checksumTimeout      = 30 * time.Second
	checksumMaxRedirects = 5
	checksumMaxBytes     = 512
)

var checksumTransport http.RoundTripper = http.DefaultTransport

// sha256sum's line: hex, space, then space (text) or * (binary) and the name; shasum -a 256 on macOS writes the same.
var checksumLine = regexp.MustCompile(`^([0-9a-f]{64}) [ *](.+)$`)

// Unlike the calls to the hub, this GET follows https-only redirects: GitHub answers a download with a 302, and only
// the device acts on the checksum, checking the download against it.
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

func httpsRedirects(next *http.Request, via []*http.Request) error {
	if len(via) > checksumMaxRedirects {
		return fmt.Errorf("more than %d redirects", checksumMaxRedirects)
	}
	if next.URL.Scheme != "https" {
		return fmt.Errorf("a redirect to %s, which is not https", next.URL.Redacted())
	}
	return nil
}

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
