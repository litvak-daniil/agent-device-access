package cli

import "github.com/litvak-daniil/agent-device-access/internal/filelock"

// The lock code is internal/filelock's, which the node's upgrade shares.
var (
	lockFile    = filelock.Lock
	tryLockFile = filelock.TryLock
	unlockFile  = filelock.Unlock
)
