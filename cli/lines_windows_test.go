package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

var (
	clixmlTag  = regexp.MustCompile(`<[^>]*>`)
	whitespace = regexp.MustCompile(`\s+`)
)

// readable is what PowerShell said, its errors out of the CLIXML that -EncodedCommand writes them in when stderr is
// a pipe, on one line: PowerShell wraps a long message at the console width.
func readable(said string) string {
	said = strings.ReplaceAll(said, "_x000D__x000A_", " ")
	return whitespace.ReplaceAllString(clixmlTag.ReplaceAllString(said, ""), " ")
}

// TestTheOneLineRunsInWindowsPowerShellAndPwsh runs the Windows one line, as add prints it, in Windows PowerShell 5.1
// and, where it is installed, PowerShell 7, with the environment `go test` has: in CI that is pwsh's, whose
// PSModulePath keeps 5.1 from loading the script functions of its own modules (Get-FileHash among them). The binary
// it downloads over HTTP is this test binary, which plays join (fakeJoin): it must get `join -` and on stdin the
// invite, with nothing around it that join would not drop (5.1 puts a byte order mark before it and CRLF after it);
// what join exits with must stop the line. A wrong sha256 runs nothing and says so; a release without a binary for
// this arch says that.
func TestTheOneLineRunsInWindowsPowerShellAndPwsh(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(binary)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(binary) }))
	defer server.Close()
	url := server.URL + "/device-access.exe"
	right := hex.EncodeToString(sum[:])
	shells := []string{"powershell.exe"}
	if _, err := exec.LookPath("pwsh.exe"); err == nil {
		shells = append(shells, "pwsh.exe")
	}
	run := func(shell, line string) (string, string, error) {
		out := filepath.Join(t.TempDir(), "joined")
		encoded := utf16.Encode([]rune(line))
		raw := make([]byte, 0, 2*len(encoded))
		for _, unit := range encoded {
			raw = append(raw, byte(unit), byte(unit>>8))
		}
		cmd := exec.Command(shell, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(raw))
		cmd.Env = append(os.Environ(), fakeJoinEnv+"="+out)
		said, err := cmd.CombinedOutput()
		got, _ := os.ReadFile(out)
		return string(got), readable(string(said)), err
	}
	for _, shell := range shells {
		for _, downloads := range [][]download{
			{{url: url, sha256: right}},
			{{url: url, sha256: right, machines: []string{"AMD64"}}, {url: url, sha256: right, machines: []string{"ARM64"}}},
		} {
			got, said, err := run(shell, oneLine("windows", downloads, goldenBlob))
			if err != nil || !strings.HasPrefix(got, "join -\n") || !strings.Contains(got, goldenBlob) {
				t.Errorf("%s, %d downloads: the line exited %v and its binary got %q; it said %s", shell, len(downloads), err, got, said)
			}
		}
		got, said, err := run(shell, oneLine("windows", []download{{url: url, sha256: strings.Repeat("0", 64)}}, goldenBlob))
		if err == nil || got != "" || !strings.Contains(said, "does not match its sha256") {
			t.Errorf("%s: with a wrong sha256 the line exited %v, ran %q, said %s", shell, err, got, said)
		}
		if got, said, err := run(shell, oneLine("windows", []download{{url: url, sha256: right}}, goldenBlob+"x")); err == nil || got == "" || !strings.Contains(said, "join exited 5") {
			t.Errorf("%s: a join that exits 5 left the line exited %v, its binary got %q, it said %s", shell, err, got, said)
		}
		other := []download{{url: url, sha256: right, machines: []string{"PDP11"}}}
		if got, said, err := run(shell, oneLine("windows", other, goldenBlob)); err == nil || got != "" || !strings.Contains(said, "the release has no binary for") {
			t.Errorf("%s: for an arch the release lacks the line exited %v, ran %q, said %s", shell, err, got, said)
		}
	}
}
