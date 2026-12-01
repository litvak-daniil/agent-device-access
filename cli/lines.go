package cli

import (
	"fmt"
	"strings"
)

// The lines add prints for the device, one shape per OS: the one line to paste, which checks the sha256 of its
// download before anything runs and gives join the invite on stdin; and the two short lines to type by hand, which
// download one binary and join with the short code, and check nothing.
//
// The URLs and the invite sit in single quotes and hold no quote, $, `, ! or # (downloadURL; the invite is
// base64url), so no shell reads them differently.

// download is a binary the one line may fetch, with its sha256. machines is what the device reports for its arch
// (deviceArch) when the line picks among the release's binaries; a single download (--download-url or --arch) has
// none, and the line takes it whatever the arch.
type download struct {
	url, sha256 string
	machines    []string
}

// oneLine is the line to paste on a device of the OS.
func oneLine(osName string, downloads []download, blob string) string {
	switch osName {
	case "windows":
		return powershellLine(downloads, blob)
	case "macos":
		return shellLine("shasum -a 256", downloads, blob)
	default:
		return shellLine("sha256sum", downloads, blob)
	}
}

// shellLine is the one line for any POSIX shell (bash, zsh, dash). With the release's binaries it first picks the one
// for `uname -m`, and stops saying the arch when the release has none. mktemp: a new 0600 file of the user's own, so no
// other local user can plant or swap the download between the sha256 check and sudo. A sha256 that does not match
// stops the && chain before chmod and sudo. printf is a shell builtin: the invite reaches join on stdin and never
// stands in a process's arguments (readable by every local user in /proc/<pid>/cmdline) or in sudo's log; sudo asks
// for the password on the terminal, not on stdin. curl -L follows a release host's redirect to its asset host.
func shellLine(checker string, downloads []download, blob string) string {
	pick, url, sum := "", "'"+downloads[0].url+"'", downloads[0].sha256
	if len(downloads[0].machines) > 0 {
		var cases strings.Builder
		for _, d := range downloads {
			fmt.Fprintf(&cases, "%s) u='%s' s=%s;; ", strings.Join(d.machines, "|"), d.url, d.sha256)
		}
		pick = `case $(uname -m) in ` + cases.String() + `*) echo "device-access: the release has no binary for $(uname -m)" >&2; false;; esac && `
		url, sum = `"$u"`, "$s"
	}
	return pick + fmt.Sprintf(`f=$(mktemp) && curl -fsSLo "$f" %s && echo "%s  $f" | %s -c - && chmod +x "$f" && printf '%%s\n' '%s' | sudo "$f" join - && rm -f "$f"`,
		url, sum, checker, blob)
}

// powershellLine is the one line for PowerShell, Windows PowerShell 5.1 as well as 7, run as Administrator. It runs in
// a script block of its own, so that its settings and variables end with it: errors stop it; no progress bar (it slows
// Invoke-WebRequest of 5.1 down many times); TLS 1.2 added to what 5.1 offers by default. With the release's binaries
// it picks the one for %PROCESSOR_ARCHITECTURE%. The download goes to the user's own %TEMP% under a random name, and
// runs only when its SHA-256 matches; the invite reaches join on stdin, which 5.1 writes with a byte order mark before
// it and CRLF after it, and join drops (node/install.go, trimPasted). The SHA-256 is .NET's, not Get-FileHash: that
// is a script function of 5.1, which 5.1 cannot load when started from PowerShell 7 (it inherits 7's PSModulePath).
// The cmdlets it uses are compiled ones, which 5.1 has without loading a module.
func powershellLine(downloads []download, blob string) string {
	pick := fmt.Sprintf("$u='%s'; $s='%s'", downloads[0].url, downloads[0].sha256)
	if len(downloads[0].machines) > 0 {
		entries := []string{}
		for _, d := range downloads {
			for _, machine := range d.machines {
				entries = append(entries, fmt.Sprintf("%s=@('%s','%s')", machine, d.url, d.sha256))
			}
		}
		pick = `$u,$s=(@{` + strings.Join(entries, ";") + `})[$env:PROCESSOR_ARCHITECTURE]; if(-not $u){throw "device-access: the release has no binary for $env:PROCESSOR_ARCHITECTURE"}`
	}
	return `& { $ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; ` +
		pick + `; $f=Join-Path $env:TEMP "device-access-$([guid]::NewGuid()).exe"; Invoke-WebRequest -UseBasicParsing $u -OutFile $f; ` +
		`if(([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($f))) -replace '-') -ne $s){Remove-Item $f; throw "device-access: the download of $u does not match its sha256"}; '` +
		blob + `' | & $f join -; $code=$LASTEXITCODE; Remove-Item $f; if($code){throw "device-access: join exited $code"} }`
}

// shortLines are the two lines to type by hand: download one binary, then join with the code, and with --gateways
// when the owner's are not the binary's (gateways ""). The code goes to join on stdin, not in its arguments, where
// every local user can read it (/proc/<pid>/cmdline, sudo's log). On Windows in PowerShell run as Administrator, in
// %TEMP% rather than in system32 where it starts; curl.exe, since curl is Invoke-WebRequest there; the gateways in
// quotes, since PowerShell passes a,b unquoted as two arguments.
func shortLines(osName, url, code, gateways string) [2]string {
	if osName == "windows" {
		join := `'` + code + `' | .\d.exe join`
		if gateways != "" {
			join += " --gateways '" + gateways + "'"
		}
		return [2]string{"cd $env:TEMP; curl.exe -fLo d.exe " + url, join}
	}
	join := "chmod +x d && printf %s " + code + " | sudo ./d join"
	if gateways != "" {
		join += " --gateways " + gateways
	}
	return [2]string{"curl -fLo d " + url, join}
}

// pasteWhere is what add says before the one line: where to paste it and what it needs.
func pasteWhere(osName string) string {
	switch osName {
	case "windows":
		return "in PowerShell run as Administrator, paste this one line"
	case "macos":
		return "in Terminal, as a user who may sudo, paste this one line (it needs curl, shasum and sudo, which macOS has)"
	default:
		return "paste this one line (it needs curl, sha256sum and sudo)"
	}
}

// shortWhere is what add says of the two short lines: where to type them, what they need, that they check nothing
// (said when the one line, which does, comes before them), and which binary they download.
func shortWhere(osName string, unchecked bool, which string) string {
	where, notes := "", []string{}
	if osName == "windows" {
		where = " in PowerShell run as Administrator"
	} else {
		notes = append(notes, "they need curl and sudo")
	}
	if unchecked {
		notes = append(notes, "they do not check the download")
	}
	if which != "" {
		notes = append(notes, which)
	}
	if len(notes) == 0 {
		return where
	}
	return where + " (" + strings.Join(notes, "; ") + ")"
}
