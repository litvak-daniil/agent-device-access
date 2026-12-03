//go:build !windows

package atomicfile

// A POSIX rename replaces an open file, and an open meets the old file or the new one: nothing clears by waiting.
func ephemeral(error) bool { return false }
