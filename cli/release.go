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

// ReleaseTag is the release of this repository whose binaries add names by default; README, "Release build", and
// .github/workflows/release.yml build them with node.Version set to the same tag.
const ReleaseTag = "v0.3.0"

// ReleaseURL is where that release's files are served: device-access-linux-<arch> for arch arm64 or amd64, each with
// <file>.sha256 beside it in the format of sha256sum. GitHub answers a release download with a 302 to its asset host.
const ReleaseURL = "https://github.com/litvak-daniil/agent-device-access/releases/download/" + ReleaseTag + "/"

// releaseDownload is add's default download URL for the device's arch.
func releaseDownload(arch string) string { return ReleaseURL + "device-access-linux-" + arch }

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
