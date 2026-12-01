//go:build unix

package node

import (
	"os"
	"path/filepath"
	"testing"
)

// TestADirectoryThatExistsBecomes0700: MkdirAll(0700) leaves a directory that is there already as it is, so a state
// directory or a config directory an earlier install or a user made 0755 would stay open to every local user.
func TestADirectoryThatExistsBecomes0700(t *testing.T) {
	for name, make := range map[string]func(dir string) error{
		"openStore":  func(dir string) error { _, err := openStore(dir); return err },
		"privateDir": privateDir,
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o755); err != nil { // past the umask
				t.Fatal(err)
			}
			if err := make(dir); err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
				t.Fatalf("the mode is %v (%v)", info.Mode().Perm(), err)
			}
		})
	}
}
