package ratchetwire

import (
	"encoding/binary"
	"fmt"
)

// Reply padding: continuation plaintext is framed as
// length(u32 LE) || payload || zero fill, where the total is rounded up to a
// multiple of PadBucket (at least one bucket). The init frame is not padded.
const (
	PadBucket    = 256
	padPrefixLen = 4
)

// padPlaintext frames payload into a 256-byte bucket multiple.
func padPlaintext(payload []byte) ([]byte, error) {
	if uint64(len(payload)) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("%w: payload too large to pad", ErrBadFrame)
	}
	total := padPrefixLen + len(payload)
	padded := ((total + PadBucket - 1) / PadBucket) * PadBucket
	if padded < PadBucket {
		padded = PadBucket
	}
	out := make([]byte, padded)
	binary.LittleEndian.PutUint32(out[:padPrefixLen], uint32(len(payload)))
	copy(out[padPrefixLen:], payload)
	return out, nil
}

// unpadPlaintext recovers the original payload. It rejects a short buffer, a
// length prefix larger than the remaining bytes, and a non-bucket total.
func unpadPlaintext(framed []byte) ([]byte, error) {
	if len(framed) < PadBucket || len(framed)%PadBucket != 0 {
		return nil, fmt.Errorf("%w: padded length %d", ErrBadFrame, len(framed))
	}
	n := uint64(binary.LittleEndian.Uint32(framed[:padPrefixLen]))
	if n > uint64(len(framed)-padPrefixLen) {
		return nil, fmt.Errorf("%w: padding length prefix %d exceeds frame", ErrBadFrame, n)
	}
	return append([]byte(nil), framed[padPrefixLen:padPrefixLen+int(n)]...), nil
}
