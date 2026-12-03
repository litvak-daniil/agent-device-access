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

// Store keeps the hub link and the session.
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
		return "", 0, fmt.Errorf("there is no macOS Keychain here (%v): set DEVICE_ACCESS_STORE=file", err)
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
	return filepath.Join(f.dir, account), nil
}

func (f fileStore) Read(account string) (string, bool, error) {
	path, err := f.path(account)
	if err != nil {
		return "", false, err
	}
	raw, err := atomicfile.ReadFile(path) // another CLI process may be replacing it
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
