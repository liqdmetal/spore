package main

// A record that carries a RETAINED signature value beside signer_withheld=true
// cannot have come from an honest producer, and the renderer used to describe it
// with the sentence "the signature was verified at delivery".
//
// MEASURED 2026-12-08 at ddcec63. sanitize() sets the flag and blanks the key in
// that order:
//
//	if msg.SenderSigPub != "" { msg.SignerWithheld = true }
//	msg.SenderSigPub = ""
//
// so an honest hosted delivery always has an EMPTY SenderSigPub beside a true
// flag. Any record with BOTH set is internally inconsistent -- and the renderer
// trusted the flag alone, asserting a verification it cannot witness even in
// principle. The reachable producer is MessageLog.readAll's legacy plaintext
// path, which accepts any JSON line into a Message without verifying anything:
//
//	{"sender_sig_pub":"zz","signer_withheld":true}
//
// rendered as "signed, signer withheld by this mailbox (the signature was
// verified at delivery; ...)".
//
// WHY THIS IS BAR 2 AND NOT WORDING. Bar 2 is "you can prove a message came from
// the person you think it did". A sentence printed for a record that was never
// signed is the renderer manufacturing exactly the assurance the bar is about,
// and it is the same ABSENT-IS-NOT-ZERO family this file's neighbours already
// pin: an unverified value must not be presented as a verified one.
//
// THE FIX DOES NOT TOUCH THE HONEST CASE. The withheld sentence is still emitted
// for the shape sanitize() actually produces; only the self-contradictory shape
// gets its own words.

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// : src blob for cmd/spore/mailboxcmd.go at ddcec63, before this guard. A LITERAL
// : sha: `HEAD:` would name the fixed file the moment this commits.
const preFixMailboxcmd = "44bd8203a4d8113588767a3666dbb799415b51f5"

// : The claim the renderer is not entitled to make about a record it cannot check.
const verificationClaim = "verified at delivery"

func renderFor(t *testing.T, msg mailbox.Message) string {
	t.Helper()
	return attributionLine(t, msg)
}

// TestARetainedSignatureCannotBeReportedAsVerified is THE GUARD. A record with a
// retained SenderSigPub beside signer_withheld=true must never be described as
// having had its signature verified.
func TestARetainedSignatureCannotBeReportedAsVerified(t *testing.T) {
	// The crafted shape: a non-empty sig that is NOT a valid 64-hex key, plus the
	// withheld flag. This is what a legacy plaintext log line can carry.
	crafted := mailbox.Message{
		SenderSigPub:   "zz", // survives validSenderSigPub, fails the honesty check
		SignerWithheld: true,
		Text:           "hello",
	}
	line := renderFor(t, crafted)

	if strings.Contains(strings.ToLower(line), verificationClaim) {
		t.Fatalf("the renderer claimed a signature was %s for a record that "+
			"carries a retained signature value beside signer_withheld -- a "+
			"shape no honest producer can emit (sanitize() blanks the key when "+
			"it sets the flag).\nRendered: %q", verificationClaim, line)
	}
	if !strings.Contains(strings.ToLower(line), "malformed") {
		t.Fatalf("the renderer did not name the inconsistency, so a reader "+
			"cannot tell this apart from ordinary withheld mail.\nRendered: %q",
			line)
	}
}

// TestControlTheHonestHostedShapeStillSaysWithheld . The fix must not silence the
// case it was built for: sanitize() produces a true flag with an EMPTY key.
func TestControlTheHonestHostedShapeStillSaysWithheld(t *testing.T) {
	honest := mailbox.Message{
		SenderSigPub:   "", // blanked by sanitize, after it saw a real key
		SignerWithheld: true,
		Text:           "hello",
	}
	line := renderFor(t, honest)
	lower := strings.ToLower(line)

	if !strings.Contains(lower, "withheld") {
		t.Fatalf("an honest hosted delivery no longer says the signer was "+
			"withheld, so the recipient cannot tell verified-but-erased mail "+
			"from mail that never carried a signature.\nRendered: %q", line)
	}
	if !strings.Contains(lower, verificationClaim) {
		t.Fatalf("the honest withheld case lost its %q clause; erasing that "+
			"fact is the original defect this renderer was fixed to avoid."+
			"\nRendered: %q", verificationClaim, line)
	}
	if strings.Contains(line, unsignedClaim) {
		t.Fatalf("the attribution contradicts itself: %q", line)
	}
}

// TestControlOrdinaryUnsignedMailIsUnchanged . A message that never carried a
// signature must still render as unsigned, not as withheld.
func TestControlOrdinaryUnsignedMailIsUnchanged(t *testing.T) {
	line := renderFor(t, mailbox.Message{Text: "hello"})
	if !strings.Contains(line, unsignedClaim) {
		t.Fatalf("plain unsigned mail no longer renders as unsigned.\n"+
			"Rendered: %q", line)
	}
	if strings.Contains(strings.ToLower(line), "withheld") {
		t.Fatalf("plain unsigned mail is described as withheld, which invents "+
			"a signature that never existed.\nRendered: %q", line)
	}
}

// TestControlThePinnedPreFixTreeHadNoSuchGuard is the NEGATIVE CONTROL, at source
// level -- deliberately the weaker instrument, labelled as such. It proves the
// guard was absent at ddcec63 and is present now; it cannot prove the guard fires,
// which the value arms above do by reading rendered output.
func TestControlThePinnedPreFixTreeHadNoSuchGuard(t *testing.T) {
	out, err := exec.Command("git", "cat-file", "blob", preFixMailboxcmd).Output()
	if err != nil {
		t.Skipf("cannot materialise the pinned pre-fix blob (%v); the value arms "+
			"above still hold", err)
	}
	pre := string(out)

	if strings.Contains(pre, "malformed: signer withheld") {
		t.Fatalf("the pinned pre-fix blob already carries the guard, so this " +
			"control measures nothing and the sha above is wrong")
	}
	// The defect's shape must be visible in that tree: the withheld branch keyed
	// on the flag alone.
	if !strings.Contains(pre, "} else if msg.SignerWithheld {") {
		t.Fatalf("the pinned pre-fix blob has no withheld branch at all; the " +
			"control is not describing the tree this fix was written against")
	}
}
