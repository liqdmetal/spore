package ratchetwire

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/liqdmetal/spore/internal/chain"
)

// ErrGrinSlateInteractive is returned when a caller tries to carry the E2
// pointer on Grin itself.
//
// Grin is MimbleWimble: a transaction is built by both parties through an
// interactive slate exchange (sender initiates, receiver signs, sender
// finalizes) and carries no memo field. There is no output script, no
// arbitrary-data slot and no address, so a 74-byte PointerPayload has nowhere
// to ride. The honest answer is a refusal that NAMES why, not the generic
// unknown-chain error -- a caller who reads "unsupported" cannot tell a
// permanent protocol limit from a chain that simply has not been wired up.
//
// It wraps ErrCarrierUnsupported, so every existing errors.Is check keeps
// working while the reason becomes specific.
var ErrGrinSlateInteractive = fmt.Errorf(
	"%w: grin settles in an interactive slate exchange with no memo field or "+
		"script slot, so the E2 pointer has no carrier; carry the body over a "+
		"chain that can hold it and use Grin only as one leg of the settlement",
	ErrCarrierUnsupported)

// GrinChainCodec refuses to carry the pointer, by name and with a reason.
//
// This is the same shape as XMRChainCodec: a chain that cannot hold the
// pointer says so at encode time, so callers pick a real rendezvous instead of
// falling back to a legacy one-shot path.
type GrinChainCodec struct{}

func (GrinChainCodec) EncodePointer(PointerPayload) (chain.Payload, error) {
	return nil, ErrGrinSlateInteractive
}

func (GrinChainCodec) DecodePointer(chain.Payload) (PointerPayload, bool) {
	return PointerPayload{}, false
}

// ErrSlateUnbound is returned for a slate that carries no binding at all. It is
// distinct from a binding MISMATCH: "nobody said which trade this is for" and
// "this is for the wrong trade" are different failures and must not read alike.
var ErrSlateUnbound = errors.New("ratchetwire: grin slate carries no binding")

// SlateBinding ties a Grin slate to the session and the trade it belongs to.
//
// WHY THIS EXISTS. Spore authenticates who a message came from. That says
// nothing about whether a given slate is the slate FOR THIS TRADE. An attacker
// who can send on an authenticated session -- or a counterparty who simply
// replays an old slate -- otherwise gets a slate accepted because the session
// was trusted. The slate is a proposal to move a specific amount in a specific
// direction; without a binding, a valid session authenticates a substitute.
//
// Slatepack has no field that carries this, so it travels in the spore body
// BESIDE the slate: the slate is opaque to us, the binding is ours.
type SlateBinding struct {
	// SessionID is the ratchet session the slate arrived on.
	SessionID [8]byte
	// SwapID names the trade. Both parties must agree it before round 1.
	SwapID [32]byte
	// SlateID is the wallet's own id for this slate.
	SlateID string
	// AmountNanogrin is the amount this slate proposes, in nanogrin.
	AmountNanogrin uint64
	// Round is the exchange round the slate belongs to: 1 initiate, 2 sign,
	// 3 finalize. A receiver must never accept a round that moved backwards.
	Round uint8

	// RefundHeight is the block height after which the trade is void. Grin has
	// no hashlock, so this deadline is what supplies atomicity: the party that
	// waits must be able to walk away at a known height.
	RefundHeight uint64
}

// Grin slate exchange rounds. Round 1 moves nothing; only the last settles.
const (
	GrinRoundInitiate uint8 = 1
	GrinRoundSign     uint8 = 2
	GrinRoundFinalize uint8 = 3
)

// maxSlateIDLen bounds the id so the encoding cannot be made ambiguous by an
// unbounded length prefix.
const maxSlateIDLen = 128

// Validate reports whether the binding is complete enough to mean anything.
//
// A zero SessionID, SwapID, SlateID, amount or RefundHeight is absent, not
// zero-valued data: there is no such thing as a swap worth nothing or a
// deadline at height 0, so each one means the caller forgot it.
func (b SlateBinding) Validate() error {
	switch {
	case b.SessionID == ([8]byte{}):
		return fmt.Errorf("%w: no session id", ErrSlateUnbound)
	case b.SwapID == ([32]byte{}):
		return fmt.Errorf("%w: no swap id", ErrSlateUnbound)
	case b.SlateID == "":
		return fmt.Errorf("%w: no slate id", ErrSlateUnbound)
	case len(b.SlateID) > maxSlateIDLen:
		return fmt.Errorf("%w: slate id is %d bytes, limit %d",
			ErrSlateUnbound, len(b.SlateID), maxSlateIDLen)
	case b.AmountNanogrin == 0:
		return fmt.Errorf("%w: no amount (a 0-nanogrin slate is not a trade)",
			ErrSlateUnbound)
	case b.RefundHeight == 0:
		return fmt.Errorf("%w: no refund height", ErrSlateUnbound)
	case b.Round < GrinRoundInitiate || b.Round > GrinRoundFinalize:
		return fmt.Errorf("%w: round %d is not one of %d..%d",
			ErrSlateUnbound, b.Round, GrinRoundInitiate, GrinRoundFinalize)
	}
	return nil
}

// Commit returns the binding's commitment.
//
// Every field is length-prefixed or fixed-width, so no two distinct bindings
// can encode to the same bytes. That matters because the commitment is what a
// counterparty checks: an ambiguous encoding would let a slate be re-presented
// under a different reading of the same bytes.
func (b SlateBinding) Commit() ([32]byte, error) {
	if err := b.Validate(); err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte("spore/grin-slate-binding/v1\x00"))
	h.Write(b.SessionID[:])
	h.Write(b.SwapID[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b.SlateID)))
	h.Write(n[:])
	h.Write([]byte(b.SlateID))
	binary.BigEndian.PutUint64(n[:], b.AmountNanogrin)
	h.Write(n[:])
	h.Write([]byte{b.Round})
	binary.BigEndian.PutUint64(n[:], b.RefundHeight)
	h.Write(n[:])

	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// VerifySlateBinding checks a received binding against the one this side
// expects, and NAMES the field that differs.
//
// A bare "binding mismatch" is unactionable: the three real failures --
// substituted slate, wrong amount, and a counterparty on a different trade --
// have completely different responses (refuse the slate, refuse the price,
// stop talking to the wrong peer). Round is checked for direction only: a
// replayed EARLIER round is refused, but a later round on the same binding is
// legitimate progress.
func VerifySlateBinding(expected, got SlateBinding) error {
	if err := expected.Validate(); err != nil {
		return fmt.Errorf("expected binding is itself incomplete: %w", err)
	}
	if err := got.Validate(); err != nil {
		return fmt.Errorf("received binding is incomplete: %w", err)
	}
	switch {
	case got.SwapID != expected.SwapID:
		return fmt.Errorf("slate belongs to a different swap: got %x want %x",
			got.SwapID[:8], expected.SwapID[:8])
	case got.SessionID != expected.SessionID:
		return fmt.Errorf("slate arrived on a different session: got %x want %x",
			got.SessionID[:], expected.SessionID[:])
	case got.SlateID != expected.SlateID:
		return fmt.Errorf("substituted slate: got %q want %q",
			got.SlateID, expected.SlateID)
	case got.AmountNanogrin != expected.AmountNanogrin:
		return fmt.Errorf("slate proposes a different amount: got %d nanogrin want %d",
			got.AmountNanogrin, expected.AmountNanogrin)
	case got.RefundHeight != expected.RefundHeight:
		return fmt.Errorf("slate carries a different refund height: got %d want %d",
			got.RefundHeight, expected.RefundHeight)
	case got.Round < expected.Round:
		return fmt.Errorf("slate went backwards in the exchange: got round %d want %d or later",
			got.Round, expected.Round)
	}
	return nil
}
