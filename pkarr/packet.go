// Package pkarr signs, opens and moves board records: Pkarr signed packets (BEP44 mutable items whose value is a
// DNS packet) through public Pkarr HTTPS gateways (Pkarr, design/relays.md).
package pkarr

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
)

// MaxPayloadBytes: a gateway answers 413 "if the payload is larger than 1072 bytes" (design/relays.md).
const MaxPayloadBytes = 1072

// Packet is one signed board record. Timestamp is the BEP44 `seq`: Unix time in microseconds; a reader keeps the
// highest one it has verified per key.
type Packet struct {
	Timestamp uint64
	V         []byte
	Sig       []byte
}

// signable is BEP44's signed buffer without salt, which Pkarr gateways check: `3:seqi<seq>e1:v<len>:<v>`.
func signable(timestamp uint64, v []byte) []byte {
	return append(fmt.Appendf(nil, "3:seqi%de1:v%d:", timestamp, len(v)), v...)
}

func Sign(key ed25519.PrivateKey, timestamp uint64, v []byte) (Packet, error) {
	if len(v) > MaxPacketBytes {
		return Packet{}, fmt.Errorf("the DNS packet is %d bytes, over the %d-byte limit", len(v), MaxPacketBytes)
	}
	return Packet{Timestamp: timestamp, V: v, Sig: ed25519.Sign(key, signable(timestamp, v))}, nil
}

// Payload is what a gateway takes and serves: signature (64) || timestamp (8, big-endian) || DNS packet.
func (p Packet) Payload() []byte {
	out := make([]byte, 0, 72+len(p.V))
	out = append(out, p.Sig...)
	out = binary.BigEndian.AppendUint64(out, p.Timestamp)
	return append(out, p.V...)
}

// Open parses a payload and checks its signature against the key it was asked for.
func Open(key ed25519.PublicKey, payload []byte) (Packet, error) {
	if len(payload) < 72 {
		return Packet{}, fmt.Errorf("the payload is %d bytes, shorter than signature and timestamp", len(payload))
	}
	if len(payload) > MaxPayloadBytes {
		return Packet{}, fmt.Errorf("the payload is %d bytes, over %d", len(payload), MaxPayloadBytes)
	}
	p := Packet{Sig: payload[:64], Timestamp: binary.BigEndian.Uint64(payload[64:72]), V: payload[72:]}
	if !ed25519.Verify(key, signable(p.Timestamp, p.V), p.Sig) {
		return Packet{}, errors.New("the payload is not signed by this key")
	}
	return p, nil
}
