package pkarr

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// A board record is a DNS answer packet (RFC 1035 wire format): header, no questions, answers only. Ours holds TXT
// answers only, all under one name `_dap.<z-base-32 key>`, each with one `key=value` character-string. Names after
// the first are compression pointers to offset 12, where the first name starts.

const (
	dnsTypeTXT = 16
	dnsClassIN = 1
	// RecordLabel is the DNS label under the key's own name that carries the TXT entries (CONTRACT.md, "Board").
	RecordLabel = "_dap"
	recordTTL   = 300
	// MaxPacketBytes: Pkarr, design/relays.md, the DNS packet is "less than 1000 bytes".
	MaxPacketBytes = 1000
	maxEntryBytes  = 255 // one TXT character-string
)

// BuildRecord encodes entries as TXT answers under _dap.<z32 key>. A packet over MaxPacketBytes is an error: a
// gateway would refuse it, and a cut record would say something else.
func BuildRecord(key ed25519.PublicKey, entries []string) ([]byte, error) {
	if len(entries) == 0 {
		return nil, errors.New("a board record needs at least one entry")
	}
	p := []byte{0, 0, 0x80, 0, 0, 0} // id 0, flags: response, qdcount 0
	p = binary.BigEndian.AppendUint16(p, uint16(len(entries)))
	p = append(p, 0, 0, 0, 0) // nscount 0, arcount 0
	for i, entry := range entries {
		if len(entry) > maxEntryBytes {
			return nil, fmt.Errorf("board entry %q is %d bytes; a TXT string holds at most %d", entry[:20], len(entry), maxEntryBytes)
		}
		if i == 0 {
			for _, label := range []string{RecordLabel, ZEncode(key)} {
				p = append(p, byte(len(label)))
				p = append(p, label...)
			}
			p = append(p, 0)
		} else {
			p = append(p, 0xC0, 12)
		}
		p = binary.BigEndian.AppendUint16(p, dnsTypeTXT)
		p = binary.BigEndian.AppendUint16(p, dnsClassIN)
		p = binary.BigEndian.AppendUint32(p, recordTTL)
		p = binary.BigEndian.AppendUint16(p, uint16(1+len(entry)))
		p = append(p, byte(len(entry)))
		p = append(p, entry...)
	}
	if len(p) > MaxPacketBytes {
		return nil, fmt.Errorf("the board record is %d bytes, over the %d-byte limit of a Pkarr packet", len(p), MaxPacketBytes)
	}
	return p, nil
}

// RecordFields reads the `key=value` strings of the TXT answers named _dap.<z32 key> into a map of lists, in the
// order they appear. Answers of other names or types are skipped.
func RecordFields(key ed25519.PublicKey, packet []byte) (map[string][]string, error) {
	records, err := parseTXT(packet)
	if err != nil {
		return nil, err
	}
	want := RecordLabel + "." + ZEncode(key)
	fields := map[string][]string{}
	for _, record := range records {
		if record.name != want {
			continue
		}
		for _, text := range record.strings {
			if name, value, ok := strings.Cut(text, "="); ok {
				fields[name] = append(fields[name], value)
			}
		}
	}
	return fields, nil
}

type txtAnswer struct {
	name    string
	strings []string
}

func parseTXT(p []byte) ([]txtAnswer, error) {
	if len(p) < 12 {
		return nil, errors.New("DNS packet shorter than its 12-byte header")
	}
	questions := int(binary.BigEndian.Uint16(p[4:]))
	answers := int(binary.BigEndian.Uint16(p[6:]))
	offset := 12
	for range questions {
		_, next, err := readName(p, offset)
		if err != nil {
			return nil, err
		}
		offset = next + 4
	}
	var out []txtAnswer
	for i := range answers {
		name, next, err := readName(p, offset)
		if err != nil {
			return nil, fmt.Errorf("answer %d: %w", i, err)
		}
		if next+10 > len(p) {
			return nil, fmt.Errorf("answer %d: truncated", i)
		}
		kind := binary.BigEndian.Uint16(p[next:])
		length := int(binary.BigEndian.Uint16(p[next+8:]))
		start := next + 10
		if start+length > len(p) {
			return nil, fmt.Errorf("answer %d: rdata runs past the packet", i)
		}
		rdata := p[start : start+length]
		offset = start + length
		if kind != dnsTypeTXT {
			continue
		}
		var texts []string
		for j := 0; j < len(rdata); {
			n := int(rdata[j])
			if j+1+n > len(rdata) {
				return nil, fmt.Errorf("answer %d: TXT string runs past its rdata", i)
			}
			texts = append(texts, string(rdata[j+1:j+1+n]))
			j += 1 + n
		}
		out = append(out, txtAnswer{name: name, strings: texts})
	}
	return out, nil
}

func readName(p []byte, offset int) (string, int, error) {
	var labels []string
	next := -1
	for hops := 0; ; {
		if offset >= len(p) {
			return "", 0, errors.New("name runs past the packet")
		}
		n := int(p[offset])
		switch {
		case n == 0:
			if next < 0 {
				next = offset + 1
			}
			return strings.Join(labels, "."), next, nil
		case n&0xC0 == 0xC0:
			if offset+1 >= len(p) {
				return "", 0, errors.New("truncated name pointer")
			}
			if next < 0 {
				next = offset + 2
			}
			hops++
			if hops > 16 {
				return "", 0, errors.New("name pointer loop")
			}
			offset = (n&0x3F)<<8 | int(p[offset+1])
		case n&0xC0 != 0:
			return "", 0, errors.New("unsupported label type")
		default:
			if offset+1+n > len(p) {
				return "", 0, errors.New("label runs past the packet")
			}
			labels = append(labels, string(p[offset+1:offset+1+n]))
			offset += 1 + n
		}
	}
}
