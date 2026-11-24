// The recipient-facing renderer must distinguish an AUTHENTICATED sender from a
// CLAIMED one.
//
// THE GAP THIS CLOSES
// -------------------
// internal/secure already verifies the envelope signature and hands back the
// signing key, and internal/mailbox already records it on the delivered message
// as Message.SenderSigPub. Measured at HEAD, that field is read NOWHERE: the
// only non-test occurrences in the tree are the three writes in mailbox.go
// (Deliver :309, receiveLong :361) and the struct comment. The renderer a
// recipient actually reads prints msg.Sender, which is chain.Incoming.Sender —
// a string the chain backend supplied that NO signature vouches for — and
// prints nothing about the signer.
//
// Consequence, and this is what the pins below measure: a message Alice truly
// signed and a message an observer injected both render with the same sender
// text. The mailbox knows the difference and discards it at the last step.
// ROADMAP-PRODUCTION bar 2 ("sender authentication is FALSE") stays true for
// the user even though the cryptographic half is already implemented and
// tested, because the fact never reaches the screen.
//
// WHAT IS AND IS NOT CLAIMED
// --------------------------
// Showing the signer does NOT make the inbox an allowlist. This is the
// attribution half of T1: the user can tell who signed what. Enforcement
// (secure.Codec.Pin, which has zero production callers as of HEAD) is the other
// half, and turning it on by default is a separate change with its own failure
// mode — a new contact's first message would vanish, which the existing
// sender_pub_test.go comment already states. This file deliberately makes the
// honest half visible and leaves enforcement alone.
//
// Every guard here FAILS on the pre-fix tree. The controls pass on BOTH trees,
// so a control cannot be mistaken for a guard and a red suite cannot be blamed
// on the harness.
package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// signedHex is a 32-byte Ed25519 public key in hex, the shape
// mailbox.encodeSigPub produces.
const signedHex = "9f2c6a1d4b7e30581c9a6f2d8b4e70135a2c9f6d1e8b4703a5c2d9f6e1b84077"
const otherHex = "11ee22dd33cc44bb55aa669977885544332211ffeeddccbbaa99887766554433"

// capturePrinted runs fn with os.Stdout swapped for a pipe and returns what it
// printed. Local variant of the capture pattern already used in this package
// (approval_test.go captureApprovalTestOutput).
func capturePrinted(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string)
	go func() {
		var b bytes.Buffer
		_, _ = b.ReadFrom(r)
		done <- b.String()
	}()
	fn()
	_ = w.Close()
	os.Stdout = orig
	return <-done
}

// render prints one message the way the recipient sees it.
func render(t *testing.T, msg mailbox.Message) string {
	t.Helper()
	return capturePrinted(t, func() { printMessage("", msg) })
}

func baseMessage() mailbox.Message {
	return mailbox.Message{
		Kind:       "text",
		TxID:       "tx-0001",
		Sender:     "dero1qchain-supplied-address",
		ReceivedAt: time.Date(2026, 11, 25, 3, 0, 0, 0, time.UTC).Unix(),
		Size:       11,
		Text:       "hello there",
	}
}

// ------------------------------------------------------------------- guards

func TestPrintMessageShowsTheAuthenticatedSigner(t *testing.T) {
	msg := baseMessage()
	msg.SenderSigPub = signedHex
	out := render(t, msg)
	if !strings.Contains(out, signedHex[:16]) {
		t.Fatalf("the authenticated signer is not shown anywhere in the rendered "+
			"message; output was:\n%s", out)
	}
}

func TestPrintMessageMarksAMissingSignerAsUnattributed(t *testing.T) {
	msg := baseMessage() // SenderSigPub empty: no signature vouches for Sender
	msg.Sender = "0xobserver-injected"
	out := render(t, msg)
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "unsigned") && !strings.Contains(lower, "unattributed") {
		t.Fatalf("a message with no authenticated signer renders identically to a "+
			"signed one; output was:\n%s", out)
	}
	if strings.Contains(lower, "signed by ") || strings.Contains(lower, "signer: ") {
		t.Fatalf("an unattributed message must not display a signer; output was:\n%s", out)
	}
}

func TestASignedAndAnInjectedMessageAreDistinguishable(t *testing.T) {
	// The load-bearing one: same claimed Sender string, one genuinely signed by
	// Alice, one carrying no signature at all. The recipient must be able to
	// tell them apart from the rendered output alone.
	genuine := baseMessage()
	genuine.SenderSigPub = signedHex
	genuine.Text = "wire the retainer"

	injected := baseMessage()
	injected.Text = "wire the retainer"

	if render(t, genuine) == render(t, injected) {
		t.Fatal("a signed message and an unsigned message with the same claimed " +
			"sender render IDENTICALLY, so the recipient cannot tell them apart")
	}
}

func TestTwoDifferentSignersUnderOneClaimedSenderDiffer(t *testing.T) {
	alice := baseMessage()
	alice.SenderSigPub = signedHex
	mallory := baseMessage()
	mallory.SenderSigPub = otherHex

	a, m := render(t, alice), render(t, mallory)
	if a == m {
		t.Fatal("two messages signed by DIFFERENT keys under the same claimed " +
			"sender render identically")
	}
	if !strings.Contains(a, signedHex[:16]) || !strings.Contains(m, otherHex[:16]) {
		t.Fatalf("each rendered message must name its own signer:\nA:\n%s\nM:\n%s", a, m)
	}
}

func TestTheChainSenderIsNotReplacedByTheSigner(t *testing.T) {
	// Two different facts: the chain-supplied sender (reachability/routing) and
	// the authenticated signer (who minted it). Showing one must not hide the
	// other — a renderer that swapped them would lose routing information.
	msg := baseMessage()
	msg.SenderSigPub = signedHex
	out := render(t, msg)
	if !strings.Contains(out, msg.Sender) {
		t.Fatalf("the chain-supplied sender disappeared from the rendering:\n%s", out)
	}
	if !strings.Contains(out, signedHex[:16]) {
		t.Fatalf("the authenticated signer disappeared from the rendering:\n%s", out)
	}
}

// ----------------------------------------------------------------- controls

func TestControlTheMessageBodyIsStillPrinted(t *testing.T) {
	msg := baseMessage()
	msg.Text = "the body must survive"
	if !strings.Contains(render(t, msg), "the body must survive") {
		t.Fatal("control failed: the message body is not printed")
	}
}

func TestControlALongBodyStillShowsItsCID(t *testing.T) {
	msg := baseMessage()
	msg.Kind = "long"
	msg.CID = "ba5eba11c0ffee00d15ea5ed"
	if !strings.Contains(render(t, msg), msg.CID) {
		t.Fatal("control failed: a long body no longer shows its CID")
	}
}

func TestControlTheLiveTailPrefixIsStillRendered(t *testing.T) {
	msg := baseMessage()
	out := capturePrinted(t, func() { printMessage(">>", msg) })
	if !strings.HasPrefix(out, ">> ") {
		t.Fatalf("control failed: the live-tail prefix is not rendered; got:\n%s", out)
	}
}

func TestControlTheTimestampAndTxIDAreStillRendered(t *testing.T) {
	msg := baseMessage()
	out := render(t, msg)
	if !strings.Contains(out, "2026-11-25 03:00:00") || !strings.Contains(out, msg.TxID) {
		t.Fatalf("control failed: timestamp/txid missing from the rendering:\n%s", out)
	}
}
