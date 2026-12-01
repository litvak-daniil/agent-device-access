package node

import (
	"crypto/ed25519"
	"fmt"
	"sync"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

// openOwnerRecord opens a Pkarr payload under the owner key and reads it (CONTRACT.md, "Board" 5.2).
func openOwnerRecord(owner ed25519.PublicKey, payload []byte) (records.Owner, error) {
	packet, err := pkarr.Open(owner, payload)
	if err != nil {
		return records.Owner{}, err
	}
	return records.ParseOwner(owner, packet)
}

// Revocations holds the newest owner record the node has verified. It is kept in owner-record.txt too, so a restart
// neither forgets a revoked token nor takes an older record back.
type Revocations struct {
	owner ed25519.PublicKey
	store *Store

	mu      sync.Mutex
	have    bool
	held    records.Owner
	payload []byte
}

// loadRevocations reads the record kept on disk. A file that the owner key does not check is an error: the node
// wrote it only after checking it, so it was damaged or replaced.
func loadRevocations(owner ed25519.PublicKey, store *Store) (*Revocations, error) {
	revocations := &Revocations{owner: owner, store: store}
	text, err := store.loadOwnerRecord()
	if err != nil || text == "" {
		return revocations, err
	}
	payload, err := wire.Unb64(text)
	record, parseErr := openOwnerRecord(owner, payload)
	if err != nil || parseErr != nil {
		return nil, fmt.Errorf("the kept owner record does not check against OWNER_KEY: it was damaged, or OWNER_KEY changed without a join "+
			"(join with the new owner's invite removes it); to start without it, remove %s", store.path(ownerRecordFile))
	}
	revocations.have, revocations.held, revocations.payload = true, record, payload
	return revocations, nil
}

func (r *Revocations) Has(jti string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.held.Jtis[jti]
}

// Offer takes a payload served for the owner key and keeps it only if the owner signed it and its timestamp is
// higher than the one held. It is written to disk before the node uses it; an error means it was not taken.
func (r *Revocations) Offer(payload []byte) (bool, error) {
	record, err := openOwnerRecord(r.owner, payload)
	if err != nil {
		return false, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.have && record.Timestamp <= r.held.Timestamp {
		return false, nil
	}
	if err := r.store.saveOwnerRecord(payload); err != nil {
		return false, err
	}
	r.have, r.held, r.payload = true, record, payload
	return true, nil
}

// Held returns the payload held (nil when none), its timestamp, its rev_seq and how many tokens it revokes.
func (r *Revocations) Held() (payload []byte, timestamp uint64, revSeq int64, revoked int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.payload, r.held.Timestamp, r.held.RevSeq, len(r.held.Jtis)
}

// Payload returns the payload held (nil when none) and its rev_seq.
func (r *Revocations) Payload() ([]byte, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.payload, r.held.RevSeq
}

// forgetOwnerRecordOfAnotherOwner removes a kept record that owner does not check: the record of a previous owner
// key says nothing about the new owner's tokens, and the node does not start with a record its owner key does not
// check.
func forgetOwnerRecordOfAnotherOwner(stateDir string, owner ed25519.PublicKey) (bool, error) {
	store := &Store{dir: stateDir}
	text, err := store.loadOwnerRecord()
	if err != nil || text == "" {
		return false, err
	}
	if payload, err := wire.Unb64(text); err == nil {
		if _, err := openOwnerRecord(owner, payload); err == nil {
			return false, nil
		}
	}
	return true, store.removeFile(ownerRecordFile)
}
