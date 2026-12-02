package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/litvak-daniil/agent-device-access/internal/atomicfile"
)

// Accounts of the secret store: what each item holds.
const (
	ownerKeyAccount      = "owner-key"      // the owner's Ed25519 seed (b64)
	passesAccount        = "passes"         // b64 of JSON {jti: exp}: every pass granted, until a day after it expired
	revocationsAccount   = "revocations"    // b64 of JSON {"rev_seq","timestamp_us","revoked":{jti: exp}}
	defaultSenderAccount = "default-sender" // the user `use` stored last
	// issuerSessionAccount: b64 of JSON {"access_token","refresh_token","expires_at","user_id","email"}, from login.
	issuerSessionAccount = "issuer-session"
	// issuerPassesAccount: b64 of JSON {jti: {"exp","sub"}}, every pass this machine got from the issuer for its own
	// key (request, a pass by the rule, a renewal) until it expires, which logout deletes (cli/logout.go).
	issuerPassesAccount = "issuer-passes"
	// issuerNamesAccount: b64 of JSON {"<name>": true}, every <name> whose sender:<name> got a pass from the issuer,
	// kept until logout (an expired pass leaves issuer-passes, its sender:<name> stays), which deletes them.
	issuerNamesAccount = "issuer-names"
	// requestAgentsAccount: b64 of JSON {"<agent>": true}, every agent name with a request-key:<agent>, for logout.
	requestAgentsAccount = "request-agents"
)

func senderAccount(name string) string   { return "sender:" + name }   // `<seed>:<pass>`
func inviteAccount(device string) string { return "invite:" + device } // `<invite public key>:<exp>`

// renewalAccount: b64 of JSON {"jti","sender_key","devices","kinds","days","agent","granted","failed_at","failure"},
// next to sender:<name> when `request` got that pass from the issuer: the request to send again and how its renewal
// went (cli/renewal.go). It holds no secret.
func renewalAccount(name string) string { return "renewal:" + name }

// requestKeyAccount: the user's own Ed25519 seed (b64) that `request` made, one per agent name ("" is no agent).
func requestKeyAccount(agent string) string {
	if agent == "" {
		return "request-key"
	}
	return "request-key:" + agent
}

// shortCodeAccount: `<code in canonical form>:<timestamp of its record>`, until the device joined.
func shortCodeAccount(device string) string { return "short-code:" + device }

// Store keeps the owner's and the users' secrets.
type Store interface {
	// Read returns the item, or "" and false when it does not exist.
	Read(account string) (string, bool, error)
	Write(account, value string) error
	Delete(account string) error
	// Where says where the items are, for messages.
	Where() string
}

// openStore is the store DEVICE_ACCESS_STORE names: "keychain" (the macOS login Keychain, service
// DEVICE_ACCESS_KEYCHAIN_SERVICE) or "file" (0600 files in <config dir>/secrets). Unset: the Keychain on macOS, files
// elsewhere.
func openStore() (Store, error) {
	kind := os.Getenv("DEVICE_ACCESS_STORE")
	if kind == "" {
		kind = "file"
		if runtime.GOOS == "darwin" {
			kind = "keychain"
		}
	}
	switch kind {
	case "keychain":
		service := os.Getenv("DEVICE_ACCESS_KEYCHAIN_SERVICE")
		if service == "" {
			service = "device-access"
		}
		if !safeText.MatchString(service) {
			return nil, fmt.Errorf("DEVICE_ACCESS_KEYCHAIN_SERVICE %q has characters outside %s", service, safeText)
		}
		return keychain{service: service}, nil
	case "file":
		dir, err := configDir()
		if err != nil {
			return nil, err
		}
		return fileStore{dir: filepath.Join(dir, "secrets")}, nil
	}
	return nil, fmt.Errorf("DEVICE_ACCESS_STORE is %q; it is keychain or file", kind)
}

// configDir is $XDG_CONFIG_HOME/device-access when XDG_CONFIG_HOME is set; else ~/.config/device-access on macOS and
// Linux, and %AppData%\device-access on Windows (os.UserConfigDir), where a user's settings go.
func configDir() (string, error) {
	if base := os.Getenv("XDG_CONFIG_HOME"); base != "" {
		return filepath.Join(base, "device-access"), nil
	}
	if runtime.GOOS == "windows" {
		appData, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(appData, "device-access"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "device-access"), nil
}

// keychain is the macOS login Keychain through /usr/bin/security. A value never enters a process argument: writes go
// through `security -i`, which reads its command from stdin (`security help add-generic-password`: "Use of the -p or
// -w options is insecure."). `security -i` cuts a command line near 4096 characters, so longer ones are refused.
type keychain struct{ service string }

const (
	securityPath        = "/usr/bin/security"
	keychainItemMissing = 44
	maxCommandChars     = 4000
)

// safeText: `security -i` splits its command line on whitespace and quotes; names and values stay in this alphabet.
var safeText = regexp.MustCompile(`^[A-Za-z0-9_.:\-]+$`)

func (k keychain) Where() string { return "Keychain service " + k.service }

func (k keychain) run(stdin string, args ...string) (string, int, error) {
	cmd := exec.Command(securityPath, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return "", exit.ExitCode(), nil
	}
	if err != nil {
		return "", 0, fmt.Errorf("there is no macOS Keychain here (%v): set DEVICE_ACCESS_STORE=file or DEVICE_ACCESS_BUNDLE", err)
	}
	return string(out), 0, nil
}

func (k keychain) Read(account string) (string, bool, error) {
	if !safeText.MatchString(account) {
		return "", false, fmt.Errorf("the Keychain account %q has characters security would split on", account)
	}
	out, code, err := k.run("", "find-generic-password", "-s", k.service, "-a", account, "-w")
	switch {
	case err != nil:
		return "", false, err
	case code == keychainItemMissing:
		return "", false, nil
	case code != 0:
		return "", false, fmt.Errorf("security could not read %s/%s (exit %d), locked?", k.service, account, code)
	}
	return strings.TrimRight(out, "\n"), true, nil
}

func (k keychain) Write(account, value string) error {
	if !safeText.MatchString(account) || !safeText.MatchString(value) {
		return fmt.Errorf("a Keychain account or value for %s has characters security -i would split on", account)
	}
	command := fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s\n", k.service, account, value)
	if len(command) > maxCommandChars {
		// A longer line is cut, and -U would replace the item with the cut value before security fails.
		return fmt.Errorf("%s/%s would be %d characters, over %d", k.service, account, len(command), maxCommandChars)
	}
	if _, code, err := k.run(command, "-i"); err != nil || code != 0 {
		return fmt.Errorf("security could not store %s/%s (exit %d, %v)", k.service, account, code, err)
	}
	if stored, _, err := k.Read(account); err != nil || stored != value {
		return fmt.Errorf("%s/%s reads back different from what was stored (%v)", k.service, account, err)
	}
	return nil
}

func (k keychain) Delete(account string) error {
	_, code, err := k.run("", "delete-generic-password", "-s", k.service, "-a", account)
	if err != nil || (code != 0 && code != keychainItemMissing) {
		return fmt.Errorf("security could not delete %s/%s (exit %d, %v)", k.service, account, code, err)
	}
	return nil
}

// fileStore keeps one 0600 file per item in a 0700 directory. Windows has no such modes (Go keeps only the read-only
// bit): there a file gets the access list of its directory, which for %AppData% by default lets in the user, SYSTEM
// and the Administrators.
type fileStore struct{ dir string }

func (f fileStore) Where() string { return f.dir }

// path is the item's file; an account outside the store's alphabet (a "/" or "..") is refused, so that no item lands
// outside the directory.
func (f fileStore) path(account string) (string, error) {
	if !safeText.MatchString(account) || strings.Contains(account, "..") {
		return "", fmt.Errorf("the store account %q has characters outside %s", account, safeText)
	}
	return filepath.Join(f.dir, strings.ReplaceAll(account, ":", "_")), nil
}

func (f fileStore) Read(account string) (string, bool, error) {
	path, err := f.path(account)
	if err != nil {
		return "", false, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return strings.TrimSpace(string(raw)), true, nil
}

func (f fileStore) Write(account, value string) error {
	path, err := f.path(account)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, []byte(value+"\n"), 0o600)
}

func (f fileStore) Delete(account string) error {
	path, err := f.path(account)
	if err != nil {
		return err
	}
	err = os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
