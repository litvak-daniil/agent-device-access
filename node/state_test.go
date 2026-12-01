package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/pkarr"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// ownerEntries is an owner record's TXT entries: the rev_seq and the revoked token ids.
func ownerEntries(revSeq int, jtis ...string) []string {
	entries := []string{"v=dap/3", fmt.Sprintf("rev_seq=%d", revSeq)}
	if len(jtis) > 0 {
		entries = append(entries, "revoked="+strings.Join(jtis, ","))
	}
	return entries
}

// signedRecord is the Pkarr payload of a record under key, signed by signer (the key's own private key, or another).
func signedRecord(t *testing.T, signer ed25519.PrivateKey, key ed25519.PublicKey, timestamp uint64, entries []string) []byte {
	t.Helper()
	v, err := pkarr.BuildRecord(key, entries)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pkarr.Sign(signer, timestamp, v)
	if err != nil {
		t.Fatal(err)
	}
	return packet.Payload()
}

func (r *rig) ownerRecord(timestamp uint64, revSeq int, jtis ...string) []byte {
	return signedRecord(r.t, r.owner.priv, r.owner.pub, timestamp, ownerEntries(revSeq, jtis...))
}

// TestOwnerRecordSurvivesARestart: Offer, restart, junk, still refused. The node keeps the newest owner record on
// disk, so a restart forgets no revoked token, and neither a record signed by another key nor an older owner-signed
// one replaces it.
func TestOwnerRecordSurvivesARestart(t *testing.T) {
	r := newRig(t)
	if taken, err := r.node.revocations.Offer(r.ownerRecord(50, 5, testID("j1"))); !taken || err != nil {
		t.Fatalf("the owner's record was not taken: %v", err)
	}
	r.restart()
	junk := signedRecord(t, newParty(t).priv, r.owner.pub, 1<<62, ownerEntries(9))
	older := r.ownerRecord(49, 6)
	for name, payload := range map[string][]byte{"junk": junk, "older": older} {
		if taken, err := r.node.revocations.Offer(payload); taken || err != nil {
			t.Fatalf("after the restart the %s record was taken (err %v)", name, err)
		}
	}
	if answer := r.handle(orderMessage(r.token(nil), r.order("after restart", nil))); answer.Reason != "token revoked" {
		t.Fatalf("after a restart the revoked token got %+v", answer)
	}
	r.restart()
	if answer := r.handle(orderMessage(r.token(nil), r.order("after a second restart", nil))); answer.Reason != "token revoked" {
		t.Fatalf("after a second restart the revoked token got %+v", answer)
	}
}

// TestOwnerRecordParsing: a record without v=dap/3, without one rev_seq, or with a malformed id is not taken.
func TestOwnerRecordParsing(t *testing.T) {
	r := newRig(t)
	for name, entries := range map[string][]string{
		"no version":    {"rev_seq=1"},
		"v2 version":    {"v=dap/2", "rev_seq=1"},
		"two rev_seq":   {"v=dap/3", "rev_seq=1", "rev_seq=2"},
		"rev_seq text":  {"v=dap/3", "rev_seq=one"},
		"a short id":    {"v=dap/3", "rev_seq=1", "revoked=abc"},
		"an id in caps": {"v=dap/3", "rev_seq=1", "revoked=" + strings.ToUpper(testID("x"))},
	} {
		if taken, _ := r.node.revocations.Offer(signedRecord(t, r.owner.priv, r.owner.pub, 10, entries)); taken {
			t.Fatalf("%s: taken", name)
		}
	}
	jtis := []string{testID("a"), testID("b"), testID("c"), testID("d"), testID("e"), testID("f"), testID("g"), testID("h")}
	entries := []string{"v=dap/3", "rev_seq=3", "revoked=" + strings.Join(jtis[:7], ","), "revoked=" + jtis[7]}
	if taken, err := r.node.revocations.Offer(signedRecord(t, r.owner.priv, r.owner.pub, 10, entries)); !taken || err != nil {
		t.Fatalf("a record with two revoked entries was not taken: %v", err)
	}
	for _, jti := range jtis {
		if !r.node.revocations.Has(jti) {
			t.Fatalf("%s is not revoked", jti)
		}
	}
}

// TestAKeptOwnerRecordThatDoesNotCheckStopsTheNode: the node wrote the file only after checking it, so a file that
// does not check was damaged or replaced; starting without it would accept revoked tokens.
func TestAKeptOwnerRecordThatDoesNotCheckStopsTheNode(t *testing.T) {
	r := newRig(t)
	forged := signedRecord(t, newParty(t).priv, r.owner.pub, 9, ownerEntries(1))
	if err := os.WriteFile(filepath.Join(r.dir, ownerRecordFile), []byte(wire.B64(forged)), 0o600); err != nil {
		t.Fatal(err)
	}
	store, _ := openStore(r.dir)
	if _, err := newNode(Config{Name: "box", OwnerKey: r.owner.pub}, r.nodeKey.priv, store, fixedClock()); err == nil || !strings.Contains(err.Error(), ownerRecordFile) {
		t.Fatalf("newNode err %v, want a refusal naming %s", err, ownerRecordFile)
	}
}

// TestJoinForgetsTheOwnerRecordOfAnotherOwner: a re-join with an invite of another owner key removes the kept record
// of the old key (the node would not start with it); the record of the same owner stays.
func TestJoinForgetsTheOwnerRecordOfAnotherOwner(t *testing.T) {
	r := newRig(t)
	if taken, err := r.node.revocations.Offer(r.ownerRecord(3, 3, testID("j1"))); !taken || err != nil {
		t.Fatalf("the owner's record was not taken: %v", err)
	}
	if forgotten, err := forgetOwnerRecordOfAnotherOwner(r.dir, r.owner.pub); forgotten || err != nil {
		t.Fatalf("the same owner's record was removed (%v)", err)
	}
	newOwner := newParty(t)
	if forgotten, err := forgetOwnerRecordOfAnotherOwner(r.dir, newOwner.pub); !forgotten || err != nil {
		t.Fatalf("the old owner's record was kept (%v)", err)
	}
	store, _ := openStore(r.dir)
	if _, err := newNode(Config{Name: "box", OwnerKey: newOwner.pub}, r.nodeKey.priv, store, fixedClock()); err != nil {
		t.Fatalf("the node does not start for the new owner: %v", err)
	}
	if forgotten, err := forgetOwnerRecordOfAnotherOwner(t.TempDir(), newOwner.pub); forgotten || err != nil {
		t.Fatalf("a state directory without a record: %v %v", forgotten, err)
	}
}

// TestATornLastLineIsCutAtStart: a power loss during an append leaves a last line without "\n"; the node starts,
// cuts it off, keeps every whole line, and the next append starts on a line of its own.
func TestATornLastLineIsCutAtStart(t *testing.T) {
	r := newRig(t)
	kept := orderMessage(r.token(nil), r.order("kept", map[string]any{"args": map[string]any{"text": "kept"}}))
	first := r.handle(kept)
	whole := map[string][]byte{}
	for _, name := range []string{answersFile, journalFile} {
		raw, err := os.ReadFile(filepath.Join(r.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		whole[name] = raw
		torn := append(append([]byte{}, raw...), []byte(`{"order_id":"`+testID("cut")+`","answer":"P.si`)...)
		if err := os.WriteFile(filepath.Join(r.dir, name), torn, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	capture := captureLog(t)
	r.restart()
	for name, raw := range whole {
		now, _ := os.ReadFile(filepath.Join(r.dir, name))
		if string(now) != string(raw) {
			t.Fatalf("%s after the start is %q, want the whole lines %q", name, now, raw)
		}
		if !strings.Contains(capture.text(), name+": cut a torn last line of") {
			t.Fatalf("the cut of %s is not logged:\n%s", name, capture.text())
		}
	}
	if repeat := r.handle(kept); repeat.Output != first.Output {
		t.Fatalf("the kept answer is gone: %+v", repeat)
	}
	r.handle(orderMessage(r.token(nil), r.order("next", nil)))
	r.restart()
	if got := len(r.node.journalCopy()); got != 2 {
		t.Fatalf("journal has %d entries after the next append and a restart, want 2", got)
	}
}

// TestACorruptLineBeforeTheLastStopsTheNode: only the last line can be cut by a crash; anything else is damage.
func TestACorruptLineBeforeTheLastStopsTheNode(t *testing.T) {
	r := newRig(t)
	record, _ := json.Marshal(answerRecord{OrderID: testID("ok"), Answer: "P.sig"})
	content := "not json\n" + string(record) + "\n"
	if err := os.WriteFile(filepath.Join(r.dir, answersFile), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	store, _ := openStore(r.dir)
	if _, err := newNode(Config{Name: "box", OwnerKey: r.owner.pub}, r.nodeKey.priv, store, fixedClock()); err == nil || !strings.Contains(err.Error(), answersFile) {
		t.Fatalf("newNode err %v, want a refusal naming %s", err, answersFile)
	}
}

// TestAKeyWriteCutShortLeavesNoKeyFile: a node key whose write fails leaves no node-key.txt, so the next start makes
// a key instead of failing forever on an empty file.
func TestAKeyWriteCutShortLeavesNoKeyFile(t *testing.T) {
	dir := t.TempDir()
	runWithoutFileGrowth(t, "key", dir)
	if _, err := os.Stat(filepath.Join(dir, nodeKeyFile)); !os.IsNotExist(err) {
		t.Fatalf("a cut write left %s: %v", nodeKeyFile, err)
	}
	priv, err := loadOrCreateKey(dir)
	if err != nil {
		t.Fatalf("the next start: %v", err)
	}
	again, err := loadOrCreateKey(dir)
	if err != nil || !again.Equal(priv) {
		t.Fatalf("the key is not kept: %v", err)
	}
}

// TestJoinPrintsTheKeyOfTheStateDirectory: join reports the key in node-key.txt, and refuses when whatever answers on
// the direct port reports another one (a program that holds the port instead of the node).
func TestJoinPrintsTheKeyOfTheStateDirectory(t *testing.T) {
	dir := t.TempDir()
	priv, err := loadOrCreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	own := wire.B64(priv.Public().(ed25519.PublicKey))
	if key, err := joinedNodeKey(dir, healthReply{Name: "box", NodeKey: own, LinkUp: true}); err != nil || key != own {
		t.Fatalf("key %q err %v, want %q", key, err, own)
	}
	squatter := wire.B64(newParty(t).pub)
	if _, err := joinedNodeKey(dir, healthReply{Name: "box", NodeKey: squatter, LinkUp: true}); err == nil ||
		!strings.Contains(err.Error(), "reports node key "+squatter) || !strings.Contains(err.Error(), "holds "+own) {
		t.Fatalf("err %v, want a refusal naming both keys", err)
	}
}

// TestTheDeviceRecordTimestampNeverGoesBackAcrossARestart: a node restarted within a second, whose corrected clock reads
// a little lower than before, still writes its record above the one it wrote last.
func TestTheDeviceRecordTimestampNeverGoesBackAcrossARestart(t *testing.T) {
	r := newRig(t)
	ahead := uint64(time.Unix(testNow, 0).UnixMicro()) + 5_000_000
	if err := r.node.store.savePublished(ahead); err != nil {
		t.Fatal(err)
	}
	r.restart()
	board, err := newBoard(r.node)
	if err != nil {
		t.Fatal(err)
	}
	board.client.Gateways = nil // no gateway: put only signs and keeps the timestamp
	board.put(context.Background(), []byte{0})
	kept, err := r.node.store.loadPublished()
	if board.lastPublished != ahead+1 || kept != ahead+1 || err != nil {
		t.Fatalf("published %d, kept %d (%v); want above %d", board.lastPublished, kept, err, ahead)
	}
}

// TestAPublishedFileThatCannotBeReadStopsTheNode: a missing published.txt is 0 (a node of an earlier build never wrote
// it); one that does not hold a timestamp, or cannot be read, stops the node with an error naming it, since starting
// from 0 could write the device record below the one written last.
func TestAPublishedFileThatCannotBeReadStopsTheNode(t *testing.T) {
	r := newRig(t)
	if board, err := newBoard(r.node); err != nil || board.lastPublished != 0 {
		t.Fatalf("without published.txt: %v", err)
	}
	path := filepath.Join(r.dir, publishedFile)
	if err := os.WriteFile(path, []byte("12x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newBoard(r.node); err == nil || !strings.Contains(err.Error(), publishedFile) {
		t.Fatalf("published.txt holding 12x: err %v, want one naming %s", err, publishedFile)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil { // reading a directory fails as a disk error would
		t.Fatal(err)
	}
	if _, err := newBoard(r.node); err == nil || !strings.Contains(err.Error(), publishedFile) {
		t.Fatalf("an unreadable published.txt: err %v, want one naming %s", err, publishedFile)
	}
}
