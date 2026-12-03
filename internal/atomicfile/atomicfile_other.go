//go:build !windows

package atomicfile

// ephemeral: here a rename replaces a file that is open, and no error of it clears by waiting.
func ephemeral(error) bool { return false }
