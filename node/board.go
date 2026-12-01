package node

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
)

const boardRetryEvery = time.Minute

// Board publishes the device record and fetches and re-announces the owner's record.
type Board struct {
	node   *Node
	client *pkarr.Client
	// Kept in published.txt: the next timestamp must stay higher across a restart within a second.
	lastPublished uint64
	fetchOutage   outageLog
	publishOutage outageLog
}

func newBoard(node *Node) (*Board, error) {
	lastPublished, err := node.store.loadPublished()
	if err != nil {
		return nil, err
	}
	return &Board{
		node:          node,
		lastPublished: lastPublished,
		client:        &pkarr.Client{Gateways: node.cfg.Gateways, HTTP: pkarr.HTTPClient(), Observe: node.clock.Observe},
		fetchOutage:   outageLog{what: "board: owner record fetch"},
		publishOutage: outageLog{what: "board: device record publish"},
	}, nil
}

func (b *Board) run() {
	ctx := context.Background()
	b.client.Ping(ctx)
	b.fetchOwner(ctx)
	published := b.publishOwn(ctx)
	b.reannounceOwner(ctx)
	fetch := time.NewTicker(b.node.cfg.OwnerRecordEvery)
	announce := time.NewTimer(b.nextAnnounce(published))
	for {
		select {
		case <-fetch.C:
			b.fetchOwner(ctx)
		case <-announce.C:
			published = b.publishOwn(ctx)
			b.reannounceOwner(ctx)
			announce.Reset(b.nextAnnounce(published))
		}
	}
}

func (b *Board) nextAnnounce(published bool) time.Duration {
	if published {
		return b.node.cfg.ReannounceEvery
	}
	return min(boardRetryEvery, b.node.cfg.ReannounceEvery)
}

func (b *Board) fetchOwner(ctx context.Context) {
	packet, results := b.client.GetNewest(ctx, b.node.cfg.OwnerKey)
	if !anyAnswered(results) {
		b.fetchOutage.failed(fmt.Errorf("%s", pkarr.ResultsText(results)), time.Now())
		return
	}
	b.fetchOutage.succeeded(time.Now())
	if packet == nil {
		return
	}
	taken, err := b.node.revocations.Offer(packet.Payload())
	if err != nil {
		log.Fatalf("cannot write %s: %v", ownerRecordFile, err)
	}
	if taken {
		_, timestamp, revSeq, revoked := b.node.revocations.Held()
		log.Printf("board: owner record updated: rev_seq %d, %d tokens revoked, timestamp %d (%s)", revSeq, revoked, timestamp, pkarr.ResultsText(results))
	}
}

// A 409 means a gateway holds a newer record under the node key (a clock that ran ahead): write once more above it.
func (b *Board) publishOwn(ctx context.Context) bool {
	v, err := pkarr.BuildRecord(b.node.pub, records.DeviceEntries(b.node.transport, b.node.cfg.Relays, Version))
	if err != nil {
		log.Fatalf("board: the device record cannot be built: %v", err)
	}
	results := b.put(ctx, v)
	conflict := ""
	if hasStatus(results, http.StatusConflict) {
		newest, read := b.client.GetNewest(ctx, b.node.pub)
		if newest != nil && newest.Timestamp >= b.lastPublished {
			b.lastPublished = newest.Timestamp
			results = b.put(ctx, v)
		} else {
			conflict = "; the read of the newest record after the 409 gave " + pkarr.ResultsText(read)
		}
	}
	if !pkarr.AnyOK(results) {
		b.publishOutage.failed(fmt.Errorf("%s%s", pkarr.ResultsText(results), conflict), time.Now())
		return false
	}
	b.publishOutage.succeeded(time.Now())
	log.Printf("board: device record published, timestamp %d: %s", b.lastPublished, pkarr.ResultsText(results))
	return true
}

func (b *Board) put(ctx context.Context, v []byte) []pkarr.Result {
	timestamp := max(uint64(b.node.clock.Now().UnixMicro()), b.lastPublished+1)
	packet, err := pkarr.Sign(b.node.priv, timestamp, v)
	if err != nil {
		log.Fatalf("board: %v", err)
	}
	b.lastPublished = timestamp
	if err := b.node.store.savePublished(timestamp); err != nil {
		log.Fatalf("cannot write %s: %v", publishedFile, err)
	}
	return b.client.PutAll(ctx, b.node.pub, packet)
}

// A BEP44 item may expire after 2 hours without a put.
func (b *Board) reannounceOwner(ctx context.Context) {
	payload, revSeq := b.node.revocations.Payload()
	if payload == nil {
		return
	}
	owner, err := pkarr.Open(b.node.cfg.OwnerKey, payload)
	if err != nil {
		log.Fatalf("board: the held owner record does not open: %v", err)
	}
	log.Printf("board: owner record rev_seq %d re-announced: %s", revSeq, pkarr.ResultsText(b.client.PutAll(ctx, b.node.cfg.OwnerKey, owner)))
}

func anyAnswered(results []pkarr.Result) bool {
	for _, result := range results {
		if result.Err == nil && result.Status < 500 {
			return true
		}
	}
	return false
}

func hasStatus(results []pkarr.Result, status int) bool {
	for _, result := range results {
		if result.Err == nil && result.Status == status {
			return true
		}
	}
	return false
}
