package ratchetwire

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
)

// WHY THIS FILE EXISTS.
//
// Spore authenticates WHO a message came from. That says nothing about whether
// a Grin slate is the slate FOR THIS TRADE. A Grin transfer is an interactive
// slate exchange with no memo field, so the binding cannot ride inside the
// slate -- it travels in the spore body beside it, and the receiver must check
// it. Without this, an authenticated session authenticates a SUBSTITUTE slate.
//
// This file is ADDITIVE coverage: grinslate.go is new, so no pre-fix tree
// exists whose arms could fail. The non-vacuity proof is therefore a MUTATION
// BATTERY (see tools/grin_slate_mutation_battery.py): each mutant must be
// caught BY VALUE by a named arm here, and the unmutated tree must stay green.

func completeBinding() SlateBinding {
	var sid [8]byte
	var swap [32]byte
	copy(sid[:], "sess-001")
	copy(swap[:], "swap-of-record-0000000000000000")
	return SlateBinding{
		SessionID:      sid,
		SwapID:         swap,
		SlateID:        "slate-1",
		AmountNanogrin: 1_000_000_000,
		Round:          GrinRoundInitiate,
		RefundHeight:   3_100_000,
	}
}

// ---------------------------------------------------------------------------
// THE CARRIER REFUSAL. Grin cannot hold the pointer; it must say so BY NAME.
// ---------------------------------------------------------------------------

func TestGrinCodecRefusesAndSaysWhy(t *testing.T) {
	_, err := (GrinChainCodec{}).EncodePointer(PointerPayload{Version: PointerV2})
	if err == nil {
		t.Fatal("grin encoded an E2 pointer; MimbleWimble has no memo field to carry it")
	}
	// The reason must NAME the protocol limit. A generic "unsupported" is what
	// a caller cannot act on: permanent limit and unwired chain read alike.
	for _, want := range []string{"slate", "interactive", "memo field"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal does not name %q; a caller cannot tell a protocol "+
				"limit from an unwired chain: %v", want, err)
		}
	}
	// It must stay classifiable by every existing errors.Is caller.
	if !errors.Is(err, ErrCarrierUnsupported) {
		t.Errorf("refusal does not wrap ErrCarrierUnsupported, so existing "+
			"callers stop recognising it: %v", err)
	}
}

func TestGrinCodecDecodeRefusesEveryPayload(t *testing.T) {
	for _, p := range []chain.Payload{nil, {}, []byte{0xE2, 0x21}} {
		if _, ok := (GrinChainCodec{}).DecodePointer(p); ok {
			t.Fatalf("grin decoded a pointer from %x; it never carries one", p)
		}
	}
}

// ---------------------------------------------------------------------------
// PRESENCE != ABSENCE. A binding missing a field is UNBOUND, and the refusal
// must name the field. This is the ABSENT != ZERO class: a 0-nanogrin slate and
// a 0-height deadline are not quantities, they are omissions.
// ---------------------------------------------------------------------------

func TestAnIncompleteBindingIsUnboundAndNamesTheField(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SlateBinding)
		field  string
	}{
		{"no session", func(b *SlateBinding) { b.SessionID = [8]byte{} }, "session id"},
		{"no swap", func(b *SlateBinding) { b.SwapID = [32]byte{} }, "swap id"},
		{"no slate id", func(b *SlateBinding) { b.SlateID = "" }, "slate id"},
		{"no amount", func(b *SlateBinding) { b.AmountNanogrin = 0 }, "amount"},
		{"no refund height", func(b *SlateBinding) { b.RefundHeight = 0 }, "refund height"},
		{"round zero", func(b *SlateBinding) { b.Round = 0 }, "round"},
		{"round past finalize", func(b *SlateBinding) { b.Round = 9 }, "round"},
		{"slate id too long", func(b *SlateBinding) { b.SlateID = strings.Repeat("x", 200) }, "slate id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := completeBinding()
			tc.mutate(&b)
			err := b.Validate()
			if err == nil {
				t.Fatalf("an unbound field was accepted: %+v", b)
			}
			if !errors.Is(err, ErrSlateUnbound) {
				t.Errorf("refusal is not classifiable as ErrSlateUnbound: %v", err)
			}
			if !strings.Contains(err.Error(), tc.field) {
				t.Errorf("refusal does not name %q, so a caller cannot fix it: %v",
					tc.field, err)
			}
		})
	}
}

func TestACompleteBindingValidates(t *testing.T) {
	if err := completeBinding().Validate(); err != nil {
		t.Fatalf("a complete binding was refused: %v", err)
	}
}

// ---------------------------------------------------------------------------
// THE COMMITMENT. Distinct bindings must not collide, and every field must be
// in it -- a field left out is a field an attacker can change for free.
// ---------------------------------------------------------------------------

func TestCommitCoversEveryField(t *testing.T) {
	base := completeBinding()
	want, err := base.Commit()
	if err != nil {
		t.Fatalf("complete binding did not commit: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*SlateBinding)
	}{
		{"session", func(b *SlateBinding) { b.SessionID[7] ^= 1 }},
		{"swap", func(b *SlateBinding) { b.SwapID[0] ^= 1 }},
		{"slate id", func(b *SlateBinding) { b.SlateID = "slate-2" }},
		{"amount", func(b *SlateBinding) { b.AmountNanogrin++ }},
		{"round", func(b *SlateBinding) { b.Round = GrinRoundSign }},
		{"refund height", func(b *SlateBinding) { b.RefundHeight++ }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := completeBinding()
			tc.mutate(&b)
			got, err := b.Commit()
			if err != nil {
				t.Fatalf("mutated binding did not commit: %v", err)
			}
			if got == want {
				t.Errorf("%s is not covered by the commitment, so it can be "+
					"changed without invalidating the slate", tc.name)
			}
		})
	}
}

// A length-prefix arm: without it, ("ab","c") and ("a","bc") could encode the
// same bytes and a slate could be re-presented under a different reading.
func TestSlateIDLengthIsUnambiguous(t *testing.T) {
	a := completeBinding()
	a.SlateID = "ab"
	b := completeBinding()
	b.SlateID = "abc"
	ha, err := a.Commit()
	if err != nil {
		t.Fatal(err)
	}
	hb, err := b.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if ha == hb {
		t.Error("two slate ids commit identically; the encoding is ambiguous")
	}
}

func TestCommitRefusesAnIncompleteBinding(t *testing.T) {
	b := completeBinding()
	b.AmountNanogrin = 0
	if _, err := b.Commit(); err == nil {
		t.Error("an unbound slate produced a commitment, so a receiver can be " +
			"made to check nothing")
	}
}

func TestCommitIsStable(t *testing.T) {
	b := completeBinding()
	first, err := b.Commit()
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("the commitment is not deterministic")
	}
	// The domain tag must be part of what is hashed: the same bytes under a
	// different purpose must not collide.
	raw := sha256.Sum256([]byte("spore/grin-slate-binding/v1\x00"))
	if first == raw {
		t.Error("commitment ignores its own payload")
	}
}

// ---------------------------------------------------------------------------
// VERIFICATION NAMES THE FAILURE. "mismatch" is unactionable: a substituted
// slate, a wrong amount and a wrong swap have different responses.
// ---------------------------------------------------------------------------

func TestVerifyNamesWhichFieldDiffers(t *testing.T) {
	expected := completeBinding()
	cases := []struct {
		name   string
		mutate func(*SlateBinding)
		want   string
	}{
		{"different swap", func(b *SlateBinding) { b.SwapID[0] ^= 1 }, "different swap"},
		{"different session", func(b *SlateBinding) { b.SessionID[0] ^= 1 }, "different session"},
		{"substituted slate", func(b *SlateBinding) { b.SlateID = "slate-evil" }, "substituted slate"},
		{"different amount", func(b *SlateBinding) { b.AmountNanogrin = 999 }, "different amount"},
		{"different refund", func(b *SlateBinding) { b.RefundHeight = 1 }, "refund height"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := completeBinding()
			tc.mutate(&got)
			err := VerifySlateBinding(expected, got)
			if err == nil {
				t.Fatalf("%s was accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("refusal does not name %q: %v", tc.want, err)
			}
		})
	}
}

// A replayed EARLIER round is a rollback attack; a LATER one is progress.
func TestTheExchangeCannotGoBackwards(t *testing.T) {
	expected := completeBinding()
	expected.Round = GrinRoundSign

	back := completeBinding()
	back.Round = GrinRoundInitiate
	if err := VerifySlateBinding(expected, back); err == nil {
		t.Fatal("a replayed earlier round was accepted; a counterparty can " +
			"rewind the exchange")
	} else if !strings.Contains(err.Error(), "backwards") {
		t.Errorf("rollback refusal does not name the direction: %v", err)
	}

	forward := completeBinding()
	forward.Round = GrinRoundFinalize
	if err := VerifySlateBinding(expected, forward); err != nil {
		t.Errorf("legitimate progress was refused: %v", err)
	}

	same := completeBinding()
	same.Round = GrinRoundSign
	if err := VerifySlateBinding(expected, same); err != nil {
		t.Errorf("the same round was refused: %v", err)
	}
}

func TestVerifyAcceptsTheExactBinding(t *testing.T) {
	if err := VerifySlateBinding(completeBinding(), completeBinding()); err != nil {
		t.Fatalf("the expected binding was refused against itself: %v", err)
	}
}

// An empty EXPECTED binding must not verify anything: that is the vacuous
// guard, where "nothing expected" silently becomes "everything accepted".
func TestAnEmptyExpectationVerifiesNothing(t *testing.T) {
	err := VerifySlateBinding(SlateBinding{}, completeBinding())
	if err == nil {
		t.Fatal("an empty expectation accepted a real slate, so the check is vacuous")
	}
	if !strings.Contains(err.Error(), "incomplete") {
		t.Errorf("empty expectation failed for the wrong reason: %v", err)
	}
}

func TestAnIncompleteReceivedBindingIsRefused(t *testing.T) {
	got := completeBinding()
	got.SwapID = [32]byte{}
	err := VerifySlateBinding(completeBinding(), got)
	if err == nil {
		t.Fatal("a received binding missing its swap id was accepted")
	}
	if !strings.Contains(err.Error(), "incomplete") {
		t.Errorf("incomplete received binding failed for the wrong reason: %v", err)
	}
}

// Round bounds are the exchange's own contract; a round outside them is not a
// round, and must not be silently coerced into one.
func TestOnlyThreeRoundsExist(t *testing.T) {
	if GrinRoundInitiate != 1 || GrinRoundSign != 2 || GrinRoundFinalize != 3 {
		t.Fatalf("round constants changed: %d %d %d",
			GrinRoundInitiate, GrinRoundSign, GrinRoundFinalize)
	}
}
