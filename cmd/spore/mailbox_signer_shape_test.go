// The renderer must not call a value "signed" that no verified signature could
// have produced.
//
// THE GAP THIS CLOSES
// -------------------
// mailbox.Message.SenderSigPub has exactly one producer: mailbox.encodeSigPub,
// which renders a 32-byte Ed25519 public key as 64 lowercase hex characters, or
// returns "" when there is no verified signer. Two shapes, no third.
//
// The renderer used a length FLOOR instead of that shape:
//
//     if len(msg.SenderSigPub) >= 16 { signer = "signed by " + msg.SenderSigPub }
//
// so any 16-character string in the field rendered as proof of authorship.
//
// THIS IS REACHABLE, NOT THEORETICAL. MessageLog.readAll accepts a legacy
// plaintext JSON line by unmarshalling it straight into Message
// (internal/mailbox/log.go), so a `sender_sig_pub` value that no codec ever
// checked can arrive on the render path with the message's text intact. The
// signature is verified once at delivery and is not re-provable from the stored
// record — the transcript binds the recipient's key and the record does not
// carry what a re-check needs — so the renderer's shape test is the last thing
// between a stored claim and the word "signed". A renderer that prints "signed
// by" for a truncated key, a nickname, or a sentence of prose invites exactly
// the conclusion the field exists to prevent:
// ROADMAP-PRODUCTION bar 2, "you can prove a message came from the person you
// think it did".
//
// WHAT IS AND IS NOT CLAIMED. This does not make the inbox an allowlist and it
// does not re-verify anything: it refuses to ASSERT authentication about a
// value the producer could not have written. Enforcement remains
// secure.Codec.Pin's separate decision.
//
// Every guard here FAILS on the pre-fix tree; the controls pass on BOTH trees,
// so a control cannot be mistaken for a guard and a red suite cannot be blamed
// on the harness.
package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// ------------------------------------------------------------------- guards

func TestATruncatedSignerIsNotDisplayedAsSigned(t *testing.T) {
	// A prefix of a real key: the shape the earlier floor happily rendered.
	msg := baseMessage()
	msg.SenderSigPub = signedHex[:16]
	out := render(t, msg)
	if strings.Contains(out, "signed by") {
		t.Fatalf("a 16-character prefix of a key rendered as authenticated proof; "+
			"no verified signature produces a 16-character signer. output:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "unsigned") {
		t.Fatalf("a message carrying a non-key signer value must be labelled "+
			"unsigned, not left ambiguous. output:\n%s", out)
	}
}

func TestANonHexSignerIsNotDisplayedAsSigned(t *testing.T) {
	// 64 characters of prose: passes any length floor, is not a key.
	msg := baseMessage()
	msg.SenderSigPub = strings.Repeat("z", 64)
	out := render(t, msg)
	if strings.Contains(out, "signed by") {
		t.Fatalf("a 64-character non-hex string rendered as authenticated proof; "+
			"hex decoding rejects it and the producer cannot emit it. output:\n%s", out)
	}
}

func TestASignerOfTheWrongKeyLengthIsNotDisplayedAsSigned(t *testing.T) {
	// Valid hex, but 48 characters: 24 bytes, not an Ed25519 public key.
	msg := baseMessage()
	msg.SenderSigPub = strings.Repeat("ab", 24)
	out := render(t, msg)
	if strings.Contains(out, "signed by") {
		t.Fatalf("a 24-byte hex value rendered as authenticated proof; the producer "+
			"only emits 32-byte keys. output:\n%s", out)
	}
}

func TestTheExactProducerShapeIsStillDisplayed(t *testing.T) {
	// The guard must not break the honest case: 64 lowercase hex characters.
	msg := baseMessage()
	msg.SenderSigPub = signedHex
	out := render(t, msg)
	if !strings.Contains(out, "signed by "+signedHex) {
		t.Fatalf("a well-formed 32-byte signer is no longer displayed as signed; "+
			"the repair rejected the honest case. output:\n%s", out)
	}
}

// ------------------------------------------------------------------ controls

func TestControlTheBodyStillPrintsThroughANonKeySigner(t *testing.T) {
	// A malformed signer must not suppress the message itself: refusing to
	// attest authorship is not the same as refusing to show the message.
	msg := baseMessage()
	msg.SenderSigPub = "not-a-key"
	msg.Text = "the body must survive a bad signer"
	if !strings.Contains(render(t, msg), "the body must survive a bad signer") {
		t.Fatal("control failed: a non-key signer suppressed the message body")
	}
}

func TestControlTheChainSenderStillPrintsThroughANonKeySigner(t *testing.T) {
	msg := baseMessage()
	msg.SenderSigPub = "not-a-key"
	msg.Sender = "dero1qstill-visible"
	if !strings.Contains(render(t, msg), "dero1qstill-visible") {
		t.Fatal("control failed: a non-key signer suppressed the chain sender")
	}
}

func TestControlValidSenderSigPubAcceptsOnlyTheProducerShape(t *testing.T) {
	// The predicate itself, pinned directly, so the guards above cannot pass
	// because the renderer stopped reading the field altogether.
	cases := []struct {
		in   string
		want bool
	}{
		{"", false},                          // no signer
		{signedHex, true},                    // the producer's shape
		{signedHex[:16], false},              // prefix
		{strings.Repeat("z", 64), false},     // prose of the right length
		{strings.Repeat("ab", 24), false},    // hex, wrong key length
		{strings.ToUpper(signedHex), true},   // a real key, spelled uppercase
		{signedHex + "00", false},            // 33 bytes
		{" " + signedHex, false},             // leading space
	}
	for _, c := range cases {
		if got := validSenderSigPub(c.in); got != c.want {
			t.Errorf("validSenderSigPub(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// TestTheStoredRecordCanCarryASignerNoCodecVerified documents the reachability
// that makes the guards above load-bearing rather than cosmetic: the log's
// legacy plaintext branch unmarshals a Message straight from a JSON line, so the
// field's content at render time is not necessarily something a codec produced.
func TestTheStoredRecordCanCarryASignerNoCodecVerified(t *testing.T) {
	var forged mailbox.Message
	line := `{"kind":"text","txid":"t","sender_sig_pub":"` + signedHex[:16] +
		`","text":"hi"}`
	if err := json.Unmarshal([]byte(line), &forged); err != nil {
		t.Fatalf("a legacy plaintext log line did not unmarshal: %v", err)
	}
	if forged.SenderSigPub != signedHex[:16] {
		t.Fatalf("the record did not carry the stored signer value; got %q",
			forged.SenderSigPub)
	}
	if validSenderSigPub(forged.SenderSigPub) {
		t.Fatal("a value that arrived off a plaintext log line was accepted as a "+
			"verified signer; the renderer would call it signed")
	}
}
