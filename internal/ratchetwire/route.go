package ratchetwire

import (
	"bytes"
	"errors"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
)

// TranscodePointer translates only a canonical E2 pointer. It cannot read a
// body, authenticate a peer, extend expiry, or fall back to a native message.
func TranscodePointer(src, dst ChainPayloadCodec, payload chain.Payload, now time.Time) (chain.Payload, Pointer, error) {
	var zero Pointer
	p, ok := src.DecodePointer(payload)
	if !ok || p.RouteOmitted || p.CID == ([32]byte{}) || p.Route == ([32]byte{}) {
		return nil, zero, ErrLegacyDowngrade
	}
	canonical, err := src.EncodePointer(p)
	if err != nil || !bytes.Equal(canonical, payload) {
		return nil, zero, errors.New("noncanonical source pointer")
	}
	ptr := p.Pointer()
	if ptr.Expired(now) {
		return nil, zero, errors.New("expired route pointer")
	}
	out, err := dst.EncodePointer(p)
	if err != nil {
		return nil, zero, err
	}
	back, ok := dst.DecodePointer(out)
	if !ok || back != p {
		return nil, zero, errors.New("destination cannot preserve all pointer fields")
	}
	return out, ptr, nil
}
