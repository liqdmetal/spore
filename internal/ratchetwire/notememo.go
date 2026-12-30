package ratchetwire

import (
	"bytes"
	"fmt"

	"github.com/liqdmetal/spore/internal/chain"
)

// NoteMemoSize is the size of a decrypted Zcash or MASP note memo.
// Never put this frame in a public transaction memo.
const NoteMemoSize = 512
const noteMagic = "\xffSPORE"

// EncodeNoteMemo returns the significant bytes for a zero-padding wallet
// or MASP MemoBytes::from_bytes. The length includes trailing pointer zeros.
func EncodeNoteMemo(p chain.Payload) ([]byte, error) {
	if _, err := ParsePointerPayload(p); err != nil {
		return nil, err
	}
	if len(p) > 255 {
		return nil, fmt.Errorf("pointer too long for note memo")
	}
	return append(append([]byte(noteMagic), byte(len(p))), p...), nil
}

// DecodeNoteMemo requires the entire decrypted field, including padding.
func DecodeNoteMemo(raw []byte) (chain.Payload, bool) {
	if len(raw) != NoteMemoSize || !bytes.HasPrefix(raw, []byte(noteMagic)) {
		return nil, false
	}
	start := len(noteMagic) + 1
	end := start + int(raw[start-1])
	if len(bytes.Trim(raw[end:], "\x00")) != 0 {
		return nil, false
	}
	p := raw[start:end]
	if _, err := ParsePointerPayload(p); err != nil {
		return nil, false
	}
	return bytes.Clone(p), true
}
