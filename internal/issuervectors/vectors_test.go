// Package issuervectors keeps the byte vectors that the Supabase issuer function (TypeScript) must reproduce. Go is
// the reference: the test compares supabase/functions/issuer/testdata/vectors.json with what the Go packages make
// now, and `go test ./internal/issuervectors -update` rewrites the file after a deliberate format change.
package issuervectors

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

var update = flag.Bool("update", false, "rewrite the vectors file")

const vectorsFile = "../../supabase/functions/issuer/testdata/vectors.json"

// Vectors is the file's shape. Seeds are the contract's test vector (bytes 00..1f), never a real key.
type Vectors struct {
	Note           string      `json:"note"`
	OwnerSeed      string      `json:"owner_seed"`
	OwnerKey       string      `json:"owner_key"`
	OwnerKeyZ32    string      `json:"owner_key_z32"`
	Token          wire.Token  `json:"token"`
	TokenBlob      string      `json:"token_blob"`
	Invite         wire.Invite `json:"invite"`
	InviteBlob     string      `json:"invite_blob"`
	RevSeq         int64       `json:"rev_seq"`
	RevokedJtis    []string    `json:"revoked_jtis"`
	OwnerEntries   []string    `json:"owner_entries"`
	RecordHex      string      `json:"record_hex"`
	TimestampUs    uint64      `json:"timestamp_us"`
	SignableHex    string      `json:"signable_hex"`
	PutPayloadHex  string      `json:"put_payload_hex"`
	PutURLFor      string      `json:"put_url_for_gateway"`
	PutURLGateway  string      `json:"put_url_gateway"`
	MaxRecordBytes int         `json:"max_record_bytes"`
	// What lib.ts mirrors of wire's checks: the kinds (sorted) and the patterns' source text.
	Kinds        []string `json:"kinds"`
	NamePattern  string   `json:"name_pattern"`
	IDPattern    string   `json:"id_pattern"`
	AgentPattern string   `json:"agent_pattern"`
}

func build() (Vectors, error) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	owner := ed25519.NewKeyFromSeed(seed)
	pub := owner.Public().(ed25519.PublicKey)
	v := Vectors{
		Note:        "Made by internal/issuervectors (Go is the reference). Test-vector seed 00..1f, not a real key.",
		OwnerSeed:   wire.B64(seed),
		OwnerKey:    wire.B64(pub),
		OwnerKeyZ32: pkarr.ZEncode(pub),
		Token: wire.Token{
			V: wire.Version, Typ: "token", Sub: "anna_claude",
			SenderKey: "ZmFrZS1zZW5kZXIta2V5LW9mLTMyLWJ5dGVzLS0tLS0",
			Hosts: []wire.HostEntry{
				{Name: "jetson", Key: "amV0c29uLTEtbm9kZS1rZXktMzItYnl0ZXMtLS0tLS0"},
				{Name: "pi-2", Key: "cGktMi1ub2RlLWtleS0zMi1ieXRlcy0tLS0tLS0tLS0"},
			},
			Kinds: []string{"info", "exec"}, Exp: 1795996800, Jti: "0123456789abcdef0123456789abcdef",
		},
		Invite: wire.Invite{
			V: wire.Version, Typ: "invite", Name: "pi-2", OwnerKey: wire.B64(pub),
			InviteSeed: "aW52aXRlLXNlZWQtb2YtMzItYnl0ZXMtLS0tLS0tLS0", Gateways: []string{"https://pkarr.pubky.app"},
			Relays: []string{"wss://nos.lol"}, Kinds: []string{"info", "exec"}, Exp: 1795996800,
		},
		RevSeq: 3,
		RevokedJtis: []string{
			"00000000000000000000000000000001", "00000000000000000000000000000002", "00000000000000000000000000000003",
			"00000000000000000000000000000004", "00000000000000000000000000000005", "00000000000000000000000000000006",
			"00000000000000000000000000000007", "00000000000000000000000000000008", "00000000000000000000000000000009",
		},
		TimestampUs:    1795900000123456,
		PutURLGateway:  "https://pkarr.pubky.app/",
		MaxRecordBytes: pkarr.MaxPacketBytes,
		Kinds:          slices.Sorted(maps.Keys(wire.Kinds)),
		NamePattern:    wire.NamePattern.String(),
		IDPattern:      wire.IDPattern.String(),
		AgentPattern:   wire.AgentPattern.String(),
	}
	var err error
	if v.TokenBlob, err = wire.Sign(owner, v.Token); err != nil {
		return v, err
	}
	if v.InviteBlob, err = wire.Sign(owner, v.Invite); err != nil {
		return v, err
	}
	v.OwnerEntries = records.OwnerEntries(v.RevSeq, v.RevokedJtis)
	record, err := pkarr.BuildRecord(pub, v.OwnerEntries)
	if err != nil {
		return v, err
	}
	v.RecordHex = hex.EncodeToString(record)
	packet, err := pkarr.Sign(owner, v.TimestampUs, record)
	if err != nil {
		return v, err
	}
	// The BEP44 signable written out here, a cross-check of what pkarr.Sign signs.
	signable := []byte("3:seqi" + strconv.FormatUint(v.TimestampUs, 10) + "e1:v" + strconv.FormatUint(uint64(len(record)), 10) + ":" + string(record))
	if !ed25519.Verify(pub, signable, packet.Sig) {
		return v, errors.New("the signable written here is not what pkarr.Sign signed")
	}
	v.SignableHex = hex.EncodeToString(signable)
	v.PutPayloadHex = hex.EncodeToString(packet.Payload())
	v.PutURLFor = pkarr.KeyURL(v.PutURLGateway, pub)
	return v, nil
}

func TestVectors(t *testing.T) {
	v, err := build()
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	path := filepath.FromSlash(vectorsFile)
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/issuervectors -update)", err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s is stale against the Go packages; run go test ./internal/issuervectors -update and make the issuer match", vectorsFile)
	}
}
