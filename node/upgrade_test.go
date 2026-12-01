package node

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestTheCLINamesTheUpgradeFilesOfThisOS(t *testing.T) {
	files, err := DeviceFilesOf(runtime.GOOS)
	if err != nil {
		t.Fatal(err)
	}
	variable := regexp.MustCompile(`%(\w+)%`)
	expand := func(path string) string {
		return variable.ReplaceAllStringFunc(path, func(name string) string { return os.Getenv(strings.Trim(name, "%")) })
	}
	if expand(files.Binary) != installed.binary || expand(files.Supervisor) != supervisorPath() || expand(files.Status) != statusPath() || expand(files.Log) != logPath() {
		t.Fatalf("the CLI reads %+v; this OS installs %s and writes %s, %s", files, installed.binary, statusPath(), logPath())
	}
	if _, err := DeviceFilesOf("freebsd"); err == nil {
		t.Fatal("an OS without an install has files")
	}
}

func TestAnUpgradeKeepsItsDirectoriesBesideTheState(t *testing.T) {
	inside := func(path, dir string) bool {
		return path == dir || strings.HasPrefix(path, dir+string(os.PathSeparator))
	}
	for _, dir := range upgradeDirs(installed.stateDir) {
		for _, owned := range installed.owned {
			if inside(dir, owned) {
				t.Errorf("%s is inside %s, which a restore replaces", dir, owned)
			}
		}
		if !slices.Contains(installed.purged, dir) {
			t.Errorf("--purge leaves %s", dir)
		}
	}
	for _, path := range []string{installed.binary, installed.envFile, installed.stateDir} {
		if !slices.ContainsFunc(installed.owned, func(owned string) bool { return inside(path, owned) }) {
			t.Errorf("a snapshot leaves out %s (it holds %v)", path, installed.owned)
		}
	}
	if installed.earlier != "" && !slices.Contains(installed.owned, installed.earlier) {
		t.Errorf("a snapshot leaves out the earlier layout's binary %s", installed.earlier)
	}
}

func TestOneUpgradeAtATime(t *testing.T) {
	dir := t.TempDir()
	release, err := lockUpgrade(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockUpgrade(dir, 0); err == nil || !strings.Contains(err.Error(), "an upgrade is running here already") || !strings.Contains(err.Error(), logPath()) {
		t.Fatalf("a second upgrade: %v", err)
	}
	release()
	again, err := lockUpgrade(dir, 0)
	if err != nil {
		t.Fatalf("after the release: %v", err)
	}
	again()
}

func TestFileTailIsTheLastLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.log")
	if err := os.WriteFile(path, []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := fileTail(path, 2); got != "two\nthree" {
		t.Fatalf("the tail %q", got)
	}
	if got := fileTail(path, 10); got != "one\ntwo\nthree" {
		t.Fatalf("a short file %q", got)
	}
	if got := fileTail(path+".missing", 2); !strings.Contains(got, "node.log.missing") {
		t.Fatalf("a missing file %q", got)
	}
}

func TestAnUpgradeInsideTheNodesUnitIsRefused(t *testing.T) {
	const unit = "device-access-node.service"
	inside := []string{
		"0::/system.slice/" + unit + "\n",
		"0::/system.slice/" + unit + "/sub\n",
		"12:cpu:/system.slice/" + unit + "\n1:name=systemd:/system.slice/" + unit + "\n",
	}
	outside := []string{
		"0::/user.slice/user-1000.slice/session-3.scope\n",
		"0::/system.slice/device-access-upgrade.service\n",
		"0::/system.slice/not-" + unit + "\n",
		"",
	}
	for _, text := range inside {
		if !inUnit(text, unit) {
			t.Errorf("%q is inside the unit", text)
		}
	}
	for _, text := range outside {
		if inUnit(text, unit) {
			t.Errorf("%q is outside the unit", text)
		}
	}
}
