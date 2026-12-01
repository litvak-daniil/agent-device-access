//go:build unix

package contract

import "strings"

const (
	succeed          = "true"
	outErrExit3      = "printf out; printf err >&2; exit 3"
	outErrPrinted    = "outerr"
	startedThenSleep = "echo started; sleep 30"
	startedPrinted   = "started\n"
	longOutput       = "head -c 70000 /dev/zero | tr '\\000' a; echo END"
	longOutputBytes  = 70004
	longOutputEnd    = "aEND\n"
)

func sixtyKiBOf(letter string) (command, printed string) {
	return "head -c 61440 /dev/zero | tr '\\000' " + letter, strings.Repeat(letter, 61440)
}

func appendLine(word, path string) string { return "echo " + word + " >> " + path }

const lineEnd = "\n"

// appendLineThenRandom: a second run of the same order would print something else.
func appendLineThenRandom(word, path string) string {
	return appendLine(word, path) + "; od -An -N8 -tx1 /dev/urandom"
}
