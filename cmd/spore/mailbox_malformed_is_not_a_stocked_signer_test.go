package main

// THE LIST SURFACE CALLED A MALFORMED RECORD "SIGNED" WHILE `mailbox get`
// CALLED THE SAME BYTES "MALFORMED".
//
// `attributionTally` is the aggregate behind `mailbox list`; `printMessage` is
// the per-record renderer behind `mailbox get`. Both classify a Message by the
// same two fields, and ONE of them put the cases in the wrong order.
//
// sanitize() (internal/mailbox/mailbox.go:216) sets SignerWithheld and THEN
// blanks SenderSigPub, in that order, so the shape an honest producer emits is
// an EMPTY key beside a true flag. A record carrying BOTH a full key value and
// the flag cannot come from that producer -- it is malformed, and printMessage
// has a branch saying exactly that.
//
// MEASURED 2026-12-10 on pre-fix blob `8d2c19d9` by driving the real
// attributionTally, the real unattributedDeliveryNote and the real printMessage
// with one such record (a full 64-hex key beside the flag):
//
//	list  attributionTally -> signed=1  withheld=0  unattributed=0
//	list  note             -> ""                       (no caveat at all)
//	get   printMessage     -> "signed by ababab...ab"   ... and, on the
//	                          withheld branch, "malformed: signer withheld AND
//	                          a signature value was retained"
//
// The false claim was the one on the surface that printed no warning. A
// recipient reading `list` saw a record counted among the VERIFIED signers.
//
// The reachable producer is MessageLog.readAll (internal/mailbox/log.go:1087),
// which unmarshals any legacy plaintext JSON line straight into a Message
// without ever verifying a signature, so `{"sender_sig_pub":"<64 hex>",
// "signer_withheld":true}` arrives on both render paths.
//
// IT ALSO MADE THE WITHHELD CLAUSE UNREACHABLE FOR ITS OWN CASE. That clause
// ends "A record that ALSO retains a key value is malformed rather than
// authenticated". With the signed case tested first, a VALID retained key could
// never reach it -- only an INVALID one ("zz") fell through -- so the
// disclaimer existed and the dangerous half of its population could not see it.
//
// THE FIX IS THE ORDER. `SignerWithheld` is now tested before
// `validSenderSigPub`. Nothing else changed: the honest withheld record has an
// empty key, so it still lands in `withheld`, and a plain signed record still
// lands in `signed`. Those two are the controls below, and they pass on BOTH
// trees -- which is what makes the failing arm evidence that the ORDER is
// load-bearing rather than the bucket values being wrong either way.

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// MALFORMED_PREFIX_BLOB is the mailboxcmd.go blob as it stood before this fix. Fetched by
// sha, not by revision, so the control keeps reading the same bytes when HEAD
// moves.
const MALFORMED_PREFIX_BLOB = "8d2c19d91af07244e6dd90dd198494dacc0b40fb"

// malformedSig is a complete, VALID Ed25519 public key in the exact 64-lowercase-
// hex shape mailbox.encodeSigPub emits. It is valid on purpose: an invalid key
// ("zz") would fall through to the withheld branch even in the broken order, so
// only a valid one exercises the collision.
const malformedSig = "abababababababababababababababababababababababababababababababab"

func malformedRecord() mailbox.Message {
	return mailbox.Message{
		TxID: "legacy-line", Kind: "text",
		SenderSigPub:   malformedSig,
		SignerWithheld: true,
		Text:           "hi",
	}
}

// prefixTally is `attributionTally` AS THE PRE-FIX BLOB ORDERED IT, written out
// so the control can run it without an overlay. The order is the whole content
// of this function and it is checked against the real blob below, so it cannot
// drift into a strawman.
func prefixTally(msgs []mailbox.Message) (signed, withheld, unattributed int) {
	for _, msg := range msgs {
		switch {
		case validSenderSigPub(msg.SenderSigPub):
			signed++
		case msg.SignerWithheld:
			withheld++
		default:
			unattributed++
		}
	}
	return signed, withheld, unattributed
}

func prefixBlobSource(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "-C", "..", "cat-file", "blob", MALFORMED_PREFIX_BLOB).Output()
	if err != nil {
		root, err2 := exec.Command("git", "-C", "../..", "cat-file", "blob", MALFORMED_PREFIX_BLOB).Output()
		if err2 != nil {
			t.Fatalf("could not read pre-fix blob %s: %v / %v", MALFORMED_PREFIX_BLOB, err, err2)
		}
		return string(root)
	}
	return string(out)
}

// ------------------------------------------------------------------ the guard

func TestAMalformedRecordIsNotCountedAsAVerifiedSigner(t *testing.T) {
	signed, withheld, unattributed := attributionTally([]mailbox.Message{malformedRecord()})

	if signed != 0 {
		t.Fatalf("the list tally counted a record that carries BOTH the withheld "+
			"flag and a retained key as a VERIFIED SIGNER (signed=%d). That record "+
			"cannot come from sanitize(), which blanks the key before the record is "+
			"stored, so no signature vouches for it and get renders it MALFORMED.",
			signed)
	}
	if withheld != 1 || unattributed != 0 {
		t.Fatalf("want the malformed record in `withheld` (the bucket whose note "+
			"says a retained key means malformed), got withheld=%d unattributed=%d",
			withheld, unattributed)
	}
}

func TestTheMalformedRecordMakesTheNoteSayMalformed(t *testing.T) {
	_, withheld, unattributed := attributionTally([]mailbox.Message{malformedRecord()})
	note := unattributedDeliveryNote(unattributed, withheld)

	if note == "" {
		t.Fatal("the note was EMPTY for an inbox whose only unattributed record is " +
			"malformed; the recipient was given no caveat at all")
	}
	if !strings.Contains(note, "malformed") {
		t.Fatalf("the note never uses the word that get uses for these same bytes, "+
			"so the two surfaces still disagree: %q", note)
	}
}

// ------------------------------------------------ controls: pass on BOTH trees

// The shape sanitize() actually produces must not move. If the reordering had
// swept honest withheld records into another bucket, this would fail.
func TestControlAnHonestWithheldRecordIsStillWithheld(t *testing.T) {
	honest := mailbox.Message{
		TxID: "hosted", Kind: "text",
		SenderSigPub:   "", // sanitize() blanked it
		SignerWithheld: true,
		Text:           "hosted mailbox, privacy on",
	}
	signed, withheld, unattributed := attributionTally([]mailbox.Message{honest})
	if signed != 0 || withheld != 1 || unattributed != 0 {
		t.Fatalf("an honest withheld record moved to signed=%d withheld=%d "+
			"unattributed=%d", signed, withheld, unattributed)
	}
}

// A genuinely signed record still counts as signed.
func TestControlAPlainSignedRecordIsStillSigned(t *testing.T) {
	signedMsg := mailbox.Message{TxID: "s", Kind: "text", SenderSigPub: malformedSig}
	signed, withheld, unattributed := attributionTally([]mailbox.Message{signedMsg})
	if signed != 1 || withheld != 0 || unattributed != 0 {
		t.Fatalf("a plain signed record moved to signed=%d withheld=%d "+
			"unattributed=%d", signed, withheld, unattributed)
	}
}

// A signer-less payload on a public chain is still unattributed.
func TestControlAnUnsignedPayloadIsStillUnattributed(t *testing.T) {
	inj := mailbox.Message{TxID: "inj", Kind: "text", SenderSigPub: ""}
	signed, withheld, unattributed := attributionTally([]mailbox.Message{inj})
	if signed != 0 || withheld != 0 || unattributed != 1 {
		t.Fatalf("an unsigned payload moved to signed=%d withheld=%d "+
			"unattributed=%d", signed, withheld, unattributed)
	}
}

// ------------------------------------------------------- the by-value control

// The control must assert what the pre-fix code ACTUALLY did. Run the pre-fix
// switch order over the malformed record: it has to report signed=1. If it did
// not, the failing arm above would not be evidence of anything.
func TestControlThePreFixOrderCalledTheMalformedRecordSigned(t *testing.T) {
	signed, withheld, unattributed := prefixTally([]mailbox.Message{malformedRecord()})
	if signed != 1 || withheld != 0 || unattributed != 0 {
		t.Fatalf("the pre-fix order produced signed=%d withheld=%d "+
			"unattributed=%d for the malformed record; it was measured at signed=1, "+
			"so this control no longer reproduces the defect it exists to prove",
			signed, withheld, unattributed)
	}
}

// And it must be READING the pre-fix blob, not a remembered copy of it: the
// blob's own source must put validSenderSigPub before SignerWithheld.
func TestControlThePreFixBlobHasTheOrderIAmBlaming(t *testing.T) {
	src := prefixBlobSource(t)
	start := strings.Index(src, "func attributionTally")
	if start < 0 {
		t.Fatalf("attributionTally not found in pre-fix blob %s", MALFORMED_PREFIX_BLOB)
	}
	end := strings.Index(src[start:], "\n}")
	if end < 0 {
		t.Fatalf("attributionTally body unterminated in pre-fix blob %s", MALFORMED_PREFIX_BLOB)
	}
	body := src[start : start+end]

	signedAt := strings.Index(body, "case validSenderSigPub(msg.SenderSigPub):")
	withheldAt := strings.Index(body, "case msg.SignerWithheld:")
	if signedAt < 0 || withheldAt < 0 {
		t.Fatalf("pre-fix attributionTally does not contain both cases: %q", body)
	}
	if signedAt > withheldAt {
		t.Fatalf("pre-fix blob %s already tested SignerWithheld first, so the "+
			"defect was not in the order and this fix targets the wrong thing",
			MALFORMED_PREFIX_BLOB)
	}
}

// liveMailboxcmd reads the file this test lives beside -- the source under test.
func liveMailboxcmd(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("mailboxcmd.go")
	if err != nil {
		t.Fatalf("could not read the live mailboxcmd.go: %v", err)
	}
	return string(b)
}

// The live source must be the fixed order. Without this the guard above could
// pass while the source silently reverted.
func TestTheLiveSourceTestsWithheldFirst(t *testing.T) {
	live := liveMailboxcmd(t)
	start := strings.Index(live, "func attributionTally")
	if start < 0 {
		t.Fatal("attributionTally not found in the live source")
	}
	end := strings.Index(live[start:], "\n}")
	body := live[start : start+end]

	signedAt := strings.Index(body, "case validSenderSigPub(msg.SenderSigPub):")
	withheldAt := strings.Index(body, "case msg.SignerWithheld:")
	if signedAt < 0 || withheldAt < 0 {
		t.Fatalf("live attributionTally does not contain both cases: %q", body)
	}
	if withheldAt > signedAt {
		t.Fatalf("the live source tests the signed case before the withheld case, " +
			"which is the pre-fix order; the malformed record is being counted as a " +
			"verified signer again")
	}
}
