package cli

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
)

// The sign-in link (docs/issuer.md): the issuer's project URL and its publishable key in one string, `<url>#<key>`, both
// public. `login <sign-in link>` keeps it in <config dir>/sign-in-link, and every later command reads the issuer from there;
// DEVICE_ACCESS_ISSUER, when set, wins over it (openIssuer). `link` prints it from whatever is configured.
const signInLinkFile = "sign-in-link"

// publishableKey: a project key as Supabase gives it (sb_publishable_..., or a legacy anon JWT with its dots).
var publishableKey = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// signInLink is the link of an issuer: its URL and its key, joined by "#".
func signInLink(base, key string) string { return base + "#" + key }

// parseSignInLink splits a sign-in link into the project URL (checked as DEVICE_ACCESS_ISSUER is) and the publishable key.
func parseSignInLink(text string) (string, string, error) {
	base, key, found := strings.Cut(strings.TrimSpace(text), "#")
	base = strings.TrimRight(base, "/")
	if !found || !publishableKey.MatchString(key) {
		return "", "", fmt.Errorf("%q is not a sign-in link <project URL>#<publishable key>: ask the owner for the line device-access link prints", text)
	}
	if err := checkIssuerURL(base, "the sign-in link's URL"); err != nil {
		return "", "", err
	}
	return base, key, nil
}

// checkIssuerURL: the project URL https://<ref>.supabase.co, without a path; http:// only on the loopback (a local
// Supabase). what names where the URL came from.
func checkIssuerURL(base, what string) error {
	u, err := url.Parse(base)
	secure := err == nil && (u.Scheme == "https" || (u.Scheme == "http" && isLoopback(u.Hostname())))
	if !secure || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s %q is not the project URL https://<ref>.supabase.co (no path; http:// only on the loopback, for a local Supabase)", what, base)
	}
	return nil
}

func signInLinkPath() (string, error) {
	dir, err := configDir()
	return filepath.Join(dir, signInLinkFile), err
}

// storedSignInLink is the link login kept: its URL, its key and the file's path; found is false when there is none.
func storedSignInLink() (base, key, path string, found bool, err error) {
	path, err = signInLinkPath()
	if err != nil {
		return "", "", "", false, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", "", path, false, nil
	}
	if err != nil {
		return "", "", path, false, err
	}
	base, key, err = parseSignInLink(string(raw))
	if err != nil {
		return "", "", path, false, fmt.Errorf("%s: %w; delete the file, then run device-access login <sign-in link>", path, err)
	}
	return base, key, path, true, nil
}

// keepSignInLink stores the link for the later commands, written as the file store writes its items.
func keepSignInLink(base, key string) (string, error) {
	path, err := signInLinkPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	return path, atomicfile.Write(path, []byte(signInLink(base, key)+"\n"), 0o600)
}

// issuerFromLink is the issuer of the sign-in link login was given, kept for the later commands. With DEVICE_ACCESS_ISSUER
// set (configured, which wins over the link) the link must name the same project: it is kept, and the environment's
// issuer serves this login.
func issuerFromLink(link string, configured *issuer, store Store, out *output) (*issuer, error) {
	base, key, err := parseSignInLink(link)
	if err != nil {
		return nil, err
	}
	if configured != nil && configured.fromEnv && configured.base != base {
		return nil, fmt.Errorf("%s is %s, which wins over the sign-in link's %s: unset %s and %s to use the link", issuerEnv, configured.base, base, issuerEnv, issuerKeyEnv)
	}
	path, err := keepSignInLink(base, key)
	if err != nil {
		return nil, err
	}
	out.say("kept the sign-in link in %s: the later commands use %s without any variable", path, base)
	if configured != nil && configured.fromEnv {
		return configured, nil
	}
	return newIssuer(base, key, "the sign-in link in "+path, false, store), nil
}

// printLink is the command link: the sign-in link of the issuer in use, on stdout.
func printLink(iss *issuer, out *output) error {
	if iss == nil {
		return needIssuer("link")
	}
	out.print(signInLink(iss.base, iss.apiKey))
	out.say("the line above is the sign-in link of %s (from %s): give it to the members, who run device-access login <sign-in link>; it holds the project URL and its publishable key, both public", iss.base, iss.source)
	return nil
}
