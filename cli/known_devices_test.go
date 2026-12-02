package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

// Two adds for one name that join with different node keys: the second pin is refused, and known_devices stays
// readable with the first.
func TestPinRefusesASecondKeyForOneName(t *testing.T) {
	known := knownDevices{path: filepath.Join(t.TempDir(), "known_devices")}
	unlock, err := lockBeside(known.path)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{randomKey(), randomKey()}
	results := make(chan error, 2)
	for _, key := range keys {
		go func() { results <- known.pin("jetson-1", key) }()
	}
	time.Sleep(100 * time.Millisecond)
	unlock()
	var refused []error
	for range 2 {
		if err := <-results; err != nil {
			refused = append(refused, err)
		}
	}
	if len(refused) != 1 || !strings.Contains(refused[0].Error(), "already pins") {
		t.Fatalf("two pins of jetson-1 with different keys: refused %v", refused)
	}
	pins, err := known.pinned()
	if err != nil || len(pins) != 1 || (pins["jetson-1"] != keys[0] && pins["jetson-1"] != keys[1]) {
		t.Fatalf("pins %v %v", pins, err)
	}
	if err := known.pin("jetson-1", pins["jetson-1"]); err != nil {
		t.Fatalf("the same key again: %v", err)
	}
	if raw, _ := os.ReadFile(known.path); strings.Count(string(raw), "\n") != 1 {
		t.Fatalf("known_devices %q, want one line", raw)
	}
}
