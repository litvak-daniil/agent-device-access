package node

import (
	"crypto/ed25519"
	"fmt"
	"sync"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

func openOwnerRecord(owner ed25519.PublicKey, payload []byte) (records.Owner, error) {
	packet, err := pkarr.Open(owner, payload)
	if err != nil {
		return records.Owner{}, err
	}
	return records.ParseOwner(owner, packet)
}

// Revocations holds the newest verified owner record, on disk so that a restart forgets no revoked token.
type Revocations struct {
	owner ed25519.PublicKey
	store *Store

	mu      sync.Mutex
	have    bool
	held    records.Owner
	payload []byte
}

// A file the owner key does not check is an error: the node wrote it only after checking it.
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

// Offer keeps a payload only if the owner signed it with a higher timestamp, and writes it to disk before use.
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

func (r *Revocations) Held() (payload []byte, timestamp uint64, revSeq int64, revoked int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.payload, r.held.Timestamp, r.held.RevSeq, len(r.held.Jtis)
}

func (r *Revocations) Payload() ([]byte, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.payload, r.held.RevSeq
}

// A previous owner key's record says nothing about the new owner's tokens, and the node does not start with it.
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
