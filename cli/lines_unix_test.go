//go:build linux || darwin

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestTheOneLineRunsInEveryShellHere runs the one line of this machine's OS, as add prints it for the release, in
// every POSIX shell installed here (sh, bash, zsh, dash): it picks the binary of `uname -m`, checks its sha256 with
// the OS's own tool, and runs it through sudo with `join -` and the invite on stdin. The release is file:// URLs of
// fake binaries (shell scripts that write what they got), sudo a script that runs its arguments. A sha256 that does
// not match runs nothing; an arch the release lacks stops the line saying so.
func TestTheOneLineRunsInEveryShellHere(t *testing.T) {
	osName := map[string]string{"linux": "linux", "darwin": "macos"}[runtime.GOOS]
	target, err := findDeviceOS(osName)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("sudo", "#!/bin/sh\nexec \"$@\"\n")
	var downloads []download
	for _, arch := range target.archs {
		binary := write(target.asset(arch.name), "#!/bin/sh\necho \""+arch.name+" $*\" > \"$OUT\"; cat >> \"$OUT\"\n")
		sum := sha256.Sum256([]byte("#!/bin/sh\necho \"" + arch.name + " $*\" > \"$OUT\"; cat >> \"$OUT\"\n"))
		downloads = append(downloads, download{url: "file://" + binary, sha256: hex.EncodeToString(sum[:]), machines: arch.machines})
	}
	machine, err := exec.Command("uname", "-m").Output()
	if err != nil {
		t.Fatal(err)
	}
	hostArch := ""
	for _, arch := range target.archs {
		for _, m := range arch.machines {
			if m == strings.TrimSpace(string(machine)) {
				hostArch = arch.name
			}
		}
	}
	if hostArch == "" {
		t.Fatalf("the release for %s has no binary for this machine's %s", osName, machine)
	}
	run := func(shell, line string) (string, string, error) {
		out := filepath.Join(t.TempDir(), "out")
		cmd := exec.Command(shell, "-c", line)
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "OUT="+out, "TMPDIR="+t.TempDir())
		said, err := cmd.CombinedOutput()
		got, _ := os.ReadFile(out)
		return string(got), string(said), err
	}
	shells := 0
	for _, shell := range []string{"/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash"} {
		if _, err := os.Stat(shell); err != nil {
			continue
		}
		shells++
		got, said, err := run(shell, oneLine(osName, downloads, goldenBlob))
		if err != nil || got != hostArch+" join -\n"+goldenBlob+"\n" {
			t.Errorf("%s: the line exited %v and its binary got %q; it said %s", shell, err, got, said)
		}
		wrong := append([]download(nil), downloads...)
		for i := range wrong {
			wrong[i].sha256 = strings.Repeat("0", 64)
		}
		if got, said, err := run(shell, oneLine(osName, wrong, goldenBlob)); err == nil || got != "" {
			t.Errorf("%s: with a wrong sha256 the line exited %v and ran the binary (%q): %s", shell, err, got, said)
		}
		other := []download{{url: downloads[0].url, sha256: downloads[0].sha256, machines: []string{"pdp11"}}}
		if got, said, err := run(shell, oneLine(osName, other, goldenBlob)); err == nil || got != "" || !strings.Contains(said, "the release has no binary for "+strings.TrimSpace(string(machine))) {
			t.Errorf("%s: for an arch the release lacks the line exited %v, ran %q, said %q", shell, err, got, said)
		}
	}
	if shells == 0 {
		t.Fatal("no POSIX shell here")
	}
}
