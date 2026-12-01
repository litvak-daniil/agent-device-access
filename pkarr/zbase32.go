package pkarr

import (
	"errors"
	"strings"
)

// z-base-32 is the key encoding in Pkarr URLs: 5-bit groups, most significant bit first, this alphabet, no
// padding. 32 bytes give 52 characters.
const zAlphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"

func ZEncode(data []byte) string {
	var out strings.Builder
	var buffer uint32
	var bits uint
	for _, b := range data {
		buffer = buffer<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out.WriteByte(zAlphabet[(buffer>>bits)&31])
		}
		buffer &= 1<<bits - 1
	}
	if bits > 0 {
		out.WriteByte(zAlphabet[(buffer<<(5-bits))&31])
	}
	return out.String()
}

// ZDecodeKey decodes a 52-character z-base-32 string into a 32-byte key.
func ZDecodeKey(s string) ([]byte, error) {
	if len(s) != 52 {
		return nil, errors.New("a z-base-32 key has 52 characters")
	}
	out := make([]byte, 0, 32)
	var buffer uint32
	var bits uint
	for i := 0; i < len(s); i++ {
		v := strings.IndexByte(zAlphabet, s[i])
		if v < 0 {
			return nil, errors.New("not a z-base-32 character: " + string(s[i]))
		}
		buffer = buffer<<5 | uint32(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buffer>>bits))
			buffer &= 1<<bits - 1
		}
	}
	if len(out) != 32 || buffer != 0 {
		return nil, errors.New("z-base-32 key does not decode to exactly 32 bytes")
	}
	return out, nil
}
