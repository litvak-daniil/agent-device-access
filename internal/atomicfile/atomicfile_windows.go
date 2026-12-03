package atomicfile

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Go opens files without FILE_SHARE_DELETE: a rename over a file open in Go fails until it closes, and an open of a
// file being replaced can fail. Go's toolchain tries these three again (cmd/internal/robustio).
func ephemeral(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}
