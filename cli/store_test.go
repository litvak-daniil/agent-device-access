package cli

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Two CLI processes of one OS user: one keeps its refreshed session while the other reads it.
func TestTheFileStoreReadsAnItemThatAnotherWriterReplaces(t *testing.T) {
	store := fileStore{dir: t.TempDir()}
	sessions := []string{strings.Repeat("a", 2000), strings.Repeat("b", 2000)}
	if err := store.Write(sessionAccount, sessions[0]); err != nil {
		t.Fatal(err)
	}
	stop, failed := make(chan struct{}), make(chan error, 1)
	go func() {
		defer close(failed)
		for reads := 1; ; reads++ {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			value, found, err := store.Read(sessionAccount)
			if err != nil || !found || value != sessions[0] && value != sessions[1] {
				failed <- fmt.Errorf("read %d: found %v, %d bytes, %v", reads, found, len(value), err)
				return
			}
		}
	}()
	var written error
	for i := 0; i < 300 && written == nil; i++ {
		written = store.Write(sessionAccount, sessions[i%2])
	}
	close(stop)
	if read := <-failed; written != nil || read != nil {
		t.Fatalf("the write: %v; the read: %v", written, read)
	}
}
