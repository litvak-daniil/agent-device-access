//go:build windows

package contract

import "strings"

// The suite's exec orders in cmd.exe, the shell of a node on Windows (shell_unix_test.go says what each does). cmd.exe's
// echo ends a line with CRLF and keeps a space before & or >, so none is written there. These first ran on GitHub's
// windows-latest runner.
const (
	succeed          = "exit 0"
	outErrExit3      = "echo out& echo err>&2& exit 3"
	outErrPrinted    = "out\r\nerr\r\n"
	startedThenSleep = "echo started& ping -n 31 127.0.0.1 >NUL" // ping waits a second between its pings
	startedPrinted   = "started\r\n"
	longOutputBytes  = 700*(99+2) + len("END\r\n")
	longOutputEnd    = "a\r\nEND\r\n"
	lineEnd          = "\r\n"
)

// longOutput is 700 lines of 99 a, then END.
var longOutput = "(for /L %i in (1,1,700) do @echo " + strings.Repeat("a", 99) + ")& echo END"

// sixtyKiBOf prints 60 lines of 1,022 times the letter, 61,440 bytes with their CRLF.
func sixtyKiBOf(letter string) (command, printed string) {
	line := strings.Repeat(letter, 1022)
	return "for /L %i in (1,1,60) do @echo " + line, strings.Repeat(line+"\r\n", 60)
}

func appendLine(word, path string) string { return "echo " + word + `>>"` + path + `"` }

// appendLineThenRandom: cmd.exe replaces each %RANDOM% by a number from 0 to 32767.
func appendLineThenRandom(word, path string) string {
	return appendLine(word, path) + "& echo %RANDOM%%RANDOM%"
}
