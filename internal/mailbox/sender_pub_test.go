// Pins for sender attribution at the mailbox ingress.
//
// THE GAP THIS CLOSES
// -------------------
// internal/secure.Codec.unwrapSender already verifies the envelope signature and
// returns the signing key, and it refuses unpinned senders once any key is
// pinned. That enforcement was UNREACHABLE from the product: Codec.Pin had
// exactly ONE call site in the whole tree and it was a test (secure_test.go:133),
// and the mailbox called DecodeText — the variant that returns no signer at all.
//
// So every delivered message recorded Message.Sender, which is
// chain.Incoming.Sender: a string the chain backend supplied and NO signature
// vouches for. A reader could not tell an authenticated speaker from a claimed
// one, and the receipt's own audit (ROADMAP-PRODUCTION bar 2) says sender
// authentication is false. This makes the authenticated fact available where the
// mailbox can record it.
//
// WHAT IS AND IS NOT CLAIMED HERE
// -------------------------------
// Recording an attributed signer does NOT make the mailbox an allowlist. A
// message from an unpinned sender still arrives; it now arrives with
// SenderSigPub set, and a policy layer above can decide. Turning pinning ON by
// default is a separate change with a separate failure mode (a new contact's
// first message would vanish), and this file deliberately does not make it.
//
// Every test below is paired so the two directions are distinguishable: an
// attributed message must carry the key, and a codec that cannot attribute must
// leave the field EMPTY rather than inventing one.
package mailbox

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// securePair builds an (alice sender, mailbox receiver) codec pair over the
// canonical inner codec, plus alice's Ed25519 signing key.
func securePair(t *testing.T, m *Mailbox) (send *secure.Codec, recv *secure.Codec, aliceSig []byte) {
	t.Helper()
	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	send, err = secure.NewSendCodec(whisper.CanonicalCodec{}, alice.Priv, m.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	recv, err = secure.NewRecvCodec(whisper.CanonicalCodec{}, m.Key())
	if err != nil {
		t.Fatal(err)
	}
	aliceSig, err = secure.SigPubOf(alice.Priv)
	if err != nil {
		t.Fatal(err)
	}
	return send, recv, aliceSig
}

// TestDeliver_RecordsTheVerifiedSignerForATextWhisper is the pin.
func TestDeliver_RecordsTheVerifiedSignerForATextWhisper(t *testing.T) {
	m := openMailbox(t)
	send, recv, aliceSig := securePair(t, m)

	payload, err := send.EncodeText("attributed hello")
	if err != nil {
		t.Fatal(err)
	}
	// inc.Sender is the chain's claim, and it deliberately does NOT match the
	// signer — the two facts are distinct and the record must not conflate them.
	inc := chain.Incoming{TxID: "tx-text", Sender: "some-chain-sender",
		TopoHeight: 7, Payload: payload}

	msgs, err := m.Deliver(context.Background(), inc, recv, func(_ context.Context, _ [32]byte) ([]byte, error) {
		t.Fatal("a text whisper must not trigger a body fetch")
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d messages, want 1", len(msgs))
	}
	got := msgs[0]
	if got.Text != "attributed hello" {
		t.Fatalf("text = %q", got.Text)
	}
	want := hex.EncodeToString(aliceSig)
	if got.SenderSigPub != want {
		t.Fatalf("SenderSigPub = %q, want the signing key %q", got.SenderSigPub, want)
	}
	// CONTROL: the chain-supplied sender is still recorded, and still different
	// from the signer. Collapsing them would swap an authenticated fact for an
	// asserted one, which is the defect in the opposite direction.
	if got.Sender != "some-chain-sender" {
		t.Fatalf("chain sender was dropped: %q", got.Sender)
	}
	if got.SenderSigPub == got.Sender {
		t.Fatal("signer and chain sender collapsed into one value")
	}
}

// TestDeliver_RecordsTheVerifiedSignerForAPointerWhisper pins the long-body path,
// which reaches receiveLong through decodePointer.
func TestDeliver_RecordsTheVerifiedSignerForAPointerWhisper(t *testing.T) {
	m := openMailbox(t)
	ptr, transport := senderToMailbox(t, m, "long attributed body")
	send, recv, aliceSig := securePair(t, m)

	payload, err := send.EncodePointer(ptr.EphemeralPub, ptr.CID)
	if err != nil {
		t.Fatal(err)
	}
	inc := chain.Incoming{TxID: "tx-ptr", Sender: "chain-says-alice",
		TopoHeight: 9, Payload: payload}

	msgs, err := m.Deliver(context.Background(), inc, recv, transport.Fetch)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d messages, want 1", len(msgs))
	}
	want := hex.EncodeToString(aliceSig)
	if msgs[0].SenderSigPub != want {
		t.Fatalf("SenderSigPub = %q, want %q", msgs[0].SenderSigPub, want)
	}
	if msgs[0].Text != "long attributed body" {
		t.Fatalf("body = %q", msgs[0].Text)
	}
}

// TestDeliver_LeavesSenderSigPubEmptyWhenTheCodecCannotAttribute is the primary
// CONTROL.
//
// CanonicalCodec does not implement SenderSignedCodec, so there is no signature
// to report. The message must still be delivered — an unattributable message is
// not a refused message — and the field must be EMPTY. Filling it with anything
// derived from the payload would be inventing a signer, which is strictly worse
// than admitting there is none.
func TestDeliver_LeavesSenderSigPubEmptyWhenTheCodecCannotAttribute(t *testing.T) {
	m := openMailbox(t)
	inner := whisper.CanonicalCodec{}

	payload, err := inner.EncodeText("unattributed hello")
	if err != nil {
		t.Fatal(err)
	}
	inc := chain.Incoming{TxID: "tx-plain", Sender: "plain-sender",
		TopoHeight: 3, Payload: payload}

	msgs, err := m.Deliver(context.Background(), inc, inner, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d messages, want 1 — unattributable is not refused",
			len(msgs))
	}
	if msgs[0].SenderSigPub != "" {
		t.Fatalf("invented a signer %q for a codec that cannot attribute",
			msgs[0].SenderSigPub)
	}
	if msgs[0].Sender != "plain-sender" {
		t.Fatalf("chain sender lost: %q", msgs[0].Sender)
	}
}

// TestDeliver_ReceivePointerInventsNoSigner pins the other empty direction.
//
// ReceivePointer is handed a pointer by the caller rather than decoding a signed
// payload off a chain, so there is no signature to read. It must say so.
func TestDeliver_ReceivePointerInventsNoSigner(t *testing.T) {
	m := openMailbox(t)
	ptr, transport := senderToMailbox(t, m, "explicit pointer body")

	msg, err := m.ReceivePointer(context.Background(), ptr, "tx-explicit",
		"caller-supplied", 11, transport.Fetch)
	if err != nil {
		t.Fatal(err)
	}
	if msg == nil {
		t.Fatal("ReceivePointer stored nothing")
	}
	if msg.SenderSigPub != "" {
		t.Fatalf("invented a signer %q from a caller-supplied pointer",
			msg.SenderSigPub)
	}
}

// TestPinnedCodecRefusesAnUnpinnedSenderEndToEnd is the control that makes the
// attribution above mean something.
//
// It proves the pinning enforcement inside unwrapSender is real and reachable
// through this ingress: with alice's key pinned, alice's message arrives; with
// only bob's key pinned, alice's message does not arrive at all. Without this,
// "we record the signer" could be satisfied by a codec that verifies nothing.
func TestPinnedCodecRefusesAnUnpinnedSenderEndToEnd(t *testing.T) {
	m := openMailbox(t)
	inner := whisper.CanonicalCodec{}
	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	send, err := secure.NewSendCodec(inner, alice.Priv, m.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := send.EncodeText("from alice")
	if err != nil {
		t.Fatal(err)
	}
	aliceSig, _ := secure.SigPubOf(alice.Priv)
	bobSig, _ := secure.SigPubOf(bob.Priv)

	// CONTROL 1: pinning ALICE lets her message through.
	allowAlice, err := secure.NewRecvCodec(inner, m.Key())
	if err != nil {
		t.Fatal(err)
	}
	allowAlice.Pin(aliceSig)
	msgs, err := m.Deliver(context.Background(),
		chain.Incoming{TxID: "tx-a1", Payload: payload}, allowAlice, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatal("a pinned sender's message was refused")
	}
	if want := hex.EncodeToString(aliceSig); msgs[0].SenderSigPub != want {
		t.Fatalf("SenderSigPub = %q, want %q", msgs[0].SenderSigPub, want)
	}

	// THE REFUSAL: pinning only BOB must drop alice's message entirely.
	allowBob, err := secure.NewRecvCodec(inner, m.Key())
	if err != nil {
		t.Fatal(err)
	}
	allowBob.Pin(bobSig)
	msgs, err = m.Deliver(context.Background(),
		chain.Incoming{TxID: "tx-a2", Payload: payload}, allowBob, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Fatalf("an unpinned sender delivered %d messages; pinning is not "+
			"enforced on this ingress", len(msgs))
	}
}

// TestDecodeTextCannotAttributeButDecodeTextSenderCan is the negative control and
// it runs on the PRE-CHANGE tree as well.
//
// The old ingress called Codec.DecodeText, whose signature has no return value
// for a signer. This asserts the information CONFLICT at the exact call the old
// code made: the same payload, through the same codec, yields a signature from
// DecodeTextSender and nothing from DecodeText. A guard on the new field is only
// meaningful if the value it reports existed and was being discarded.
func TestDecodeTextCannotAttributeButDecodeTextSenderCan(t *testing.T) {
	m := openMailbox(t)
	inner := whisper.CanonicalCodec{}
	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	send, err := secure.NewSendCodec(inner, alice.Priv, m.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := send.EncodeText("same payload, two calls")
	if err != nil {
		t.Fatal(err)
	}
	recv, err := secure.NewRecvCodec(inner, m.Key())
	if err != nil {
		t.Fatal(err)
	}

	// The call the ingress used to make: decrypts and verifies, reports no signer.
	plainText, ok := recv.DecodeText(payload)
	if !ok || plainText != "same payload, two calls" {
		t.Fatalf("DecodeText failed: %q ok=%v", plainText, ok)
	}

	// The call that carries the already-verified key.
	attrText, sigPub, ok := recv.DecodeTextSender(payload)
	if !ok || attrText != plainText {
		t.Fatalf("DecodeTextSender disagrees on the text: %q vs %q",
			attrText, plainText)
	}
	if len(sigPub) != 32 {
		t.Fatalf("DecodeTextSender returned a %d-byte signer, want 32", len(sigPub))
	}
	want, _ := secure.SigPubOf(alice.Priv)
	if hex.EncodeToString(sigPub) != hex.EncodeToString(want) {
		t.Fatal("DecodeTextSender attributed to the wrong key")
	}
}
