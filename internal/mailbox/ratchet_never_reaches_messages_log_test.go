// Package mailbox: RATCHET.md §7 says `messages.log` must NOT be used by
// ratcheted sessions. Nothing enforced it and nothing tested it.
//
// THE CLAIM AND WHY IT MATTERS. docs/RATCHET.md §6 states that a ratcheted
// 0xE2 session's plaintext "never touches the mailbox log", and §7 repeats it as
// a hard rule: plaintext from a forward-private session must not land in the
// log the mailbox keeps on the host. The log is encrypted at rest with a key
// derived from the mailbox's own X25519 scalar (log.go LogKey), which is a real
// protection -- but it is a DIFFERENT protection. The mailbox host holds that
// scalar. So a ratchet session's plaintext sitting in messages.log is readable
// by the host and survives the TTL that is supposed to rot the session state,
// which is precisely what §6 promises it will not do.
//
// MEASURED 2026-12-05, before any change here:
//
//	$ grep -rn "ratchet" internal/mailbox/*_test.go
//	  (only prekey/SPK-bundle tests -- nothing about delivery or the log)
//
//	$ grep -rln "ratchetwire" internal/mailbox/
//	  (nothing: the mailbox never names the ratchet body format)
//
// So the separation was real but ACCIDENTAL. Measured directly, with a
// syntactically valid 0xE2 body -- ratchetwire.ParseBody returns err=nil,
// kind=0xe2, an 80-byte ratchet message with a 16-byte tag -- both shipped
// codecs refuse it as text AND as a pointer:
//
//	PROBE codec=canonical  DecodeText ok=false | DecodePointer ok=false
//	PROBE codec=dero       DecodeText ok=false | DecodePointer ok=false
//
// That is why the invariant holds in production today: not because the mailbox
// refuses a ratchet body, but because the two decoders happen to parse the
// frame as neither a text whisper nor a pointer. Nothing stated that, nothing
// pinned it, and a THIRD adapter is not hypothetical -- the repo already ships
// six chain backends and P1-3 asks for one full live path.
//
// AND THE HAZARD IS REAL, not theoretical. Handed the same valid E2 body
// through a codec that decodes loosely, `Mailbox.Deliver` stores it in
// messages.log as an ordinary message:
//
//	PROBE Deliver err=<nil> msgs=1
//	PROBE IN-LOG kind="text" textlen=210
//
// So the mailbox has no structural defence of its own; the whole guarantee
// rests on every future codec refusing the frame. That is the property this
// file now pins, for each shipped codec, against a body proven valid first.
//
// WHY A GUARD AND NOT A FIRST-BYTE CHECK IN Deliver. The obvious "fix" -- have
// Deliver reject payloads starting with 0xE2 -- is the exact defect P0-2 in
// ROADMAP-PRODUCTION.md calls out: "verify framing by CID, not by content
// sniffing", and it is the bug class that made spore-peer reject ~1.6% of valid
// bodies because it once treated "starts with ASCII 4/5" as an error signal.
// Adding another content sniff here would trade a silent guarantee for a loud
// false refusal on a legitimately-encoded message. The honest move is to state
// the invariant, prove it on every codec that exists, and make a NEW codec that
// accepts a ratchet frame fail loudly instead of quietly writing to the log.
package mailbox

import (
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/ratchetwire"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// validRatchetBody builds a 0xE2 envelope that ratchetwire.ParseBody ACCEPTS.
//
// This is the load-bearing part of every arm below. An earlier version of this
// probe hand-rolled the bytes and ParseBody rejected it ("ratchet: message
// truncated"), which would have made every "the codec refuses it" arm pass for
// the wrong reason -- the codec was refusing garbage, not a ratchet frame. So
// the body is assembled from ratchet.Message's own MarshalBinary and then
// round-tripped through the real parser before any codec sees it.
func validRatchetBody(t *testing.T) chain.Payload {
	t.Helper()

	var msg ratchet.Message
	for i := range msg.Header.DHPub {
		msg.Header.DHPub[i] = 0x42
	}
	msg.Header.PN = 0
	msg.Header.N = 0
	for i := range msg.Nonce {
		msg.Nonce[i] = 0x7E
	}
	// XChaCha20-Poly1305 authentication tag: the parser's minimum ciphertext.
	msg.Ciphertext = make([]byte, 16)
	inner := msg.MarshalBinary()

	body := make([]byte, 16+len(inner))
	body[0] = ratchetwire.BodyKind
	body[1] = 0 // flags
	for i := 2; i < 10; i++ {
		body[i] = 0x11 // session id, non-zero
	}
	// handshake_len = 0 (continuation message), little-endian u16
	body[10], body[11] = 0, 0
	// message_len, little-endian u32
	n := len(inner)
	body[12] = byte(n)
	body[13] = byte(n >> 8)
	body[14] = byte(n >> 16)
	body[15] = byte(n >> 24)
	copy(body[16:], inner)

	// PROVE THE SUBJECT IS A RATCHET FRAME before asserting anything about it.
	parsed, err := ratchetwire.ParseBody(body)
	if err != nil {
		t.Fatalf("test body is not a valid ratchet frame (%v); every arm below "+
			"would pass by refusing garbage instead of a ratchet body", err)
	}
	if parsed.Kind != ratchetwire.BodyKind {
		t.Fatalf("parsed kind is 0x%02x, want 0x%02x",
			parsed.Kind, ratchetwire.BodyKind)
	}
	return chain.Payload(body)
}

// permissiveCodec decodes ANY payload as text. It is deliberately wrong: it is
// the shape a future chain adapter with a loose decoder could have, and it is
// what proves the guard is load-bearing rather than vacuous.
type permissiveCodec struct{}

func (permissiveCodec) EncodeText(string) (chain.Payload, error) {
	return chain.Payload{}, nil
}
func (permissiveCodec) EncodePointer([32]byte, [32]byte) (chain.Payload, error) {
	return chain.Payload{}, nil
}
func (permissiveCodec) DecodeText(p chain.Payload) (string, bool) {
	return string(p), true
}
func (permissiveCodec) DecodePointer(p chain.Payload) ([32]byte, [32]byte, bool) {
	return [32]byte{}, [32]byte{}, false
}

var _ whisper.Codec = permissiveCodec{}

// TestARatchetFrameIsNeverTextOrPointerOnAnyShippedCodec pins RATCHET.md §7 at
// the layer that actually enforces it: the decoders.
//
// A new chain adapter, a loosened parser, or a "be liberal in what you accept"
// refactor would make one of these arms fail, which is the point. The failure
// message names the codec, so the operator learns WHICH adapter broke the
// forward-privacy promise.
func TestARatchetFrameIsNeverTextOrPointerOnAnyShippedCodec(t *testing.T) {
	body := validRatchetBody(t)

	ourKey := make([]byte, 32)
	strict, err := secure.NewRecvCodec(whisper.CanonicalCodec{}, ourKey)
	if err != nil {
		t.Fatalf("NewRecvCodec: %v", err)
	}
	legacy, err := secure.NewRecvCodecLegacy(whisper.CanonicalCodec{}, ourKey)
	if err != nil {
		t.Fatalf("NewRecvCodecLegacy: %v", err)
	}

	codecs := []struct {
		name  string
		codec whisper.Codec
	}{
		// The bare decoders.
		{"whisper.CanonicalCodec", whisper.CanonicalCodec{}},
		{"whisper.DeroCodec", whisper.DeroCodec{}},
		// The production receive defaults. NewRecvCodec is the default for
		// public-chain inboxes and is STRICT; the legacy one deliberately
		// accepts more, which is exactly why it is worth pinning too -- its
		// looseness must stop at "accepts legacy whispers", never at "accepts
		// a ratchet frame".
		{"secure.NewRecvCodec (strict)", strict},
		{"secure.NewRecvCodecLegacy", legacy},
	}

	for _, tc := range codecs {
		tc := tc
		t.Run(tc.name+" refuses text", func(t *testing.T) {
			text, ok := tc.codec.DecodeText(body)
			if ok {
				t.Fatalf("%s decoded a 0xE2 ratchet frame as TEXT (%d bytes). "+
					"RATCHET.md §7 forbids a ratcheted session's plaintext from "+
					"reaching messages.log, and the mailbox host holds the log "+
					"key -- so this codec now hands forward-private content to "+
					"the store that outlives the session TTL", tc.name, len(text))
			}
		})
		t.Run(tc.name+" refuses a pointer", func(t *testing.T) {
			_, _, ok := tc.codec.DecodePointer(body)
			if ok {
				t.Fatalf("%s decoded a 0xE2 ratchet frame as a POINTER. The "+
					"body is not at rest behind a pointer; treating it as one "+
					"would make the mailbox fetch and store a body it should "+
					"never hold", tc.name)
			}
		})
	}
}

// TestDeliverStoresNothingForARatchetFrame walks the whole path a chain
// adapter feeds: Deliver with each shipped codec must store no message, and the
// log must stay empty.
//
// This is the end-to-end statement of §7. The decoder arms above say "no codec
// recognises the frame"; this one says "and therefore nothing lands in the log".
func TestDeliverStoresNothingForARatchetFrame(t *testing.T) {
	body := validRatchetBody(t)

	for _, tc := range []struct {
		name  string
		codec whisper.Codec
	}{
		{"canonical", whisper.CanonicalCodec{}},
		{"dero", whisper.DeroCodec{}},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			mb, err := Open(t.TempDir(), make([]byte, 32))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			inc := chain.Incoming{Payload: body, TxID: "tx-e2-ratchet"}
			msgs, err := mb.Deliver(nil, inc, tc.codec, nil)
			if err != nil {
				t.Fatalf("Deliver: %v", err)
			}
			if len(msgs) != 0 {
				t.Fatalf("%s: Deliver returned %d stored message(s) for a "+
					"ratchet frame", tc.name, len(msgs))
			}
			all, err := mb.List()
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if len(all) != 0 {
				t.Fatalf("%s: messages.log holds %d message(s) after a ratchet "+
					"frame was delivered; RATCHET.md §7 says it must hold none",
					tc.name, len(all))
			}
		})
	}
}

// TestControlAPermissiveCodecDoesWriteARatchetFrameToTheLog is the negative
// control, and it fails BY VALUE rather than by absence.
//
// It asserts the OPPOSITE of the guard, on a codec that is deliberately
// permissive, and it must SUCCEED. If this control ever stops storing the body,
// the guard above has stopped measuring anything: it would be passing because
// Deliver refuses ratchet frames structurally, and then the per-codec arms would
// be theatre. It also documents the reassuring half -- the mailbox has no
// first-byte sniff of its own, by design (P0-2: verify framing by CID, never by
// content), so the decoders ARE the guarantee.
func TestControlAPermissiveCodecDoesWriteARatchetFrameToTheLog(t *testing.T) {
	body := validRatchetBody(t)

	mb, err := Open(t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	inc := chain.Incoming{Payload: body, TxID: "tx-e2-permissive"}
	msgs, err := mb.Deliver(nil, inc, permissiveCodec{}, nil)
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("CONTROL LOST ITS SUBJECT: a permissive codec stored %d "+
			"message(s), want 1. The guard arms above can no longer distinguish "+
			"\"the codecs refuse the frame\" from \"the mailbox refuses it\"",
			len(msgs))
	}

	all, err := mb.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("CONTROL LOST ITS SUBJECT: messages.log holds %d message(s), "+
			"want 1", len(all))
	}
	// Pin the SHAPE that was stored, so the control proves the log would hold
	// recognisable forward-private content and not a rejected stub.
	if all[0].Kind != "text" {
		t.Fatalf("stored kind is %q, want \"text\"", all[0].Kind)
	}
	if len(all[0].Text) == 0 {
		t.Fatal("stored message has empty text; the control proved nothing " +
			"about content reaching the log")
	}
	// The stored payload starts with the ratchet body-kind byte. It is stored as
	// text (invalid UTF-8 becomes replacement chars), which is exactly the
	// hazard: the log would hold a ratcheted session's content under a kind
	// that looks like an ordinary message.
	if all[0].TxID != "tx-e2-permissive" {
		t.Fatalf("stored TxID is %q", all[0].TxID)
	}
}
