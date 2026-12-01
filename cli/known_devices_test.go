package cli

import (
	"path/filepath"
	"testing"
	"time"
)

// TestPinAndUnpinHoldTheLockOfKnownDevices: pin and unpin read and write known_devices under the same lock as the
// board's floor, since two CLI processes may run at once: while another holder has the lock, neither returns.
func TestPinAndUnpinHoldTheLockOfKnownDevices(t *testing.T) {
	known := knownDevices{path: filepath.Join(t.TempDir(), "known_devices")}
	if err := known.pin("jetson-1", randomKey()); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockBeside(known.path)
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan string, 2)
	go func() { _ = known.pin("jetson-2", randomKey()); finished <- "pin" }()
	go func() { _ = known.unpin("jetson-1"); finished <- "unpin" }()
	select {
	case which := <-finished:
		t.Fatalf("%s returned while another holder had the lock", which)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	for range 2 {
		select {
		case <-finished:
		case <-time.After(10 * time.Second):
			t.Fatal("pin or unpin did not return after the lock was released")
		}
	}
	pins, err := known.pinned()
	if err != nil || len(pins) != 1 || pins["jetson-2"] == "" {
		t.Fatalf("pins %v %v, want jetson-2 only", pins, err)
	}
}
