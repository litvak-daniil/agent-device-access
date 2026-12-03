package atomicfile

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Go opens files without FILE_SHARE_DELETE, so a rename over an open one fails until it closes; Go's toolchain tries
// these three again (cmd/internal/robustio).
func ephemeral(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}
