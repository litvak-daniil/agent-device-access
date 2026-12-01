//go:build unix

package contract

import "strings"

// The suite's exec orders in the shell of the node under test, /bin/sh here (cmd.exe in shell_windows_test.go), with
// what each prints.
const (
	// succeed prints nothing and exits 0.
	succeed = "true"
	// outErrExit3 prints out on stdout and err on stderr, then exits 3; outErrPrinted is the output, the two combined.
	outErrExit3   = "printf out; printf err >&2; exit 3"
	outErrPrinted = "outerr"
	// startedThenSleep prints started, then waits 30 s, longer than any timeout of the suite; startedPrinted is the
	// output it has printed by then.
	startedThenSleep = "echo started; sleep 30"
	startedPrinted   = "started\n"
	// longOutput prints longOutputBytes bytes that end in longOutputEnd, more than an answer keeps.
	longOutput      = "head -c 70000 /dev/zero | tr '\\000' a; echo END"
	longOutputBytes = 70004
	longOutputEnd   = "aEND\n"
)

// sixtyKiBOf prints 61,440 bytes of the letter (more than one answer piece) and returns them as printed.
func sixtyKiBOf(letter string) (command, printed string) {
	return "head -c 61440 /dev/zero | tr '\\000' " + letter, strings.Repeat(letter, 61440)
}

// appendLine appends the word as a line to the file; the line holds lineEnd after the word.
func appendLine(word, path string) string { return "echo " + word + " >> " + path }

const lineEnd = "\n"

// appendLineThenRandom appends the word as a line to the file, then prints 8 random bytes in hex: a second run of the
// same order would print something else.
func appendLineThenRandom(word, path string) string {
	return appendLine(word, path) + "; od -An -N8 -tx1 /dev/urandom"
}
