package cli

import (
	"fmt"
	"strings"
)

// The URLs and the invite sit in single quotes and hold no quote, $, `, ! or #, so no shell reads them differently.

// machines is empty for a single download (--download-url or --arch): the line takes it whatever the arch.
type download struct {
	url, sha256 string
	machines    []string
}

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

// mktemp: a 0600 file of the user's, so no other user can swap the download between the sha256 check and sudo.
// printf is a builtin: the invite reaches join on stdin, never /proc/<pid>/cmdline or sudo's log.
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

// No progress bar: it slows Invoke-WebRequest of 5.1 many times. SHA-256 is .NET's: 5.1 started from 7 cannot load
// Get-FileHash (it inherits 7's PSModulePath). join drops the BOM and CRLF that 5.1 writes to stdin.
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

// The code goes to join on stdin, not in its arguments, which every local user can read. On Windows: curl.exe, since
// curl is Invoke-WebRequest there, and the gateways in quotes, since PowerShell passes a,b as two arguments.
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

func pasteWhere(osName string) string {
	switch osName {
	case "windows":
		return "in PowerShell run as Administrator, paste this line"
	case "macos":
		return "in Terminal, as a user who may sudo, paste this line"
	default:
		return "in a terminal, as a user who may sudo, paste this line (it needs curl and sha256sum)"
	}
}

// shortWhere says where the two short lines run and what they need; beside the one line they run where it would, and
// they do not check the download as it does.
func shortWhere(osName string, besideOneLine bool, which string) string {
	where, notes := "", []string{}
	switch {
	case besideOneLine:
		notes = append(notes, "they do not check the download")
	case osName == "windows":
		where = " in PowerShell run as Administrator"
	default:
		notes = append(notes, "they need curl and sudo")
	}
	if which != "" {
		notes = append(notes, which)
	}
	if len(notes) == 0 {
		return where
	}
	return where + " (" + strings.Join(notes, "; ") + ")"
}
