// BAR 1'S OPEN HALF HAD NO SURFACE ON THE COMMAND OPERATORS CHECK FIRST.
//
// MEASURED 2026-12-13 at c72c47c, driving the built binary over a scratch
// mailbox holding three text records, exactly ONE carrying a valid 32-byte hex
// signer:
//
//	#   kind  received(utc)      topo       cid/txid            bytes  preview
//	0   text  2026-02-02 02:42   12         tx-3                    5  hello three
//	1   text  2026-02-02 02:41   11         tx-2                    5  hello two
//	2   text  2026-02-02 02:40   10         tx-1                    5  hello one
//
// Three rows render IDENTICALLY. "unsigned" appeared nowhere, and neither did
// "no signature", "unauthenticated", "attributed", or any count. So the one row
// this mailbox could vouch for and the two it cannot were indistinguishable on
// the surface used to survey the inbox -- which is bar 1's residual stated
// exactly ("the 'delete' half holds only where inbox records are signed"), with
// nothing telling the operator which records those were.
//
// `mailbox get` ALREADY stated it per record: printMessage carries four
// attribution states. The fact was known to the code and thrown away at the one
// place that summarises the whole inbox.
//
// WHAT THIS PIN MUST NOT GET WRONG. Empty SenderSigPub has TWO causes: no
// signature at all, and a signature that WAS verified then deliberately withheld
// by -privacy. Only the first is unauthenticated. printMessage's own comment
// records this exact error being made before, in the direction that ACCUSES the
// sender. So the withheld case is asserted separately and must never be counted
// as unattributed.
//
// STRUCTURE: every arm drives the REAL funcs (mailbox.list's helpers) over real
// mailbox.Message values, and the end-to-end arm drives the built binary so the
// note is proven to reach a recipient rather than merely exist.

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

const attributionSignedKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestTheListNotesHowManyRowsCarryNoVerifiedSigner(t *testing.T) {
	// GUARD. Three rows, one signed: the note must state the two it cannot vouch
	// for. Measured before the fix: this returned "" for the whole inbox.
	msgs := []mailbox.Message{
		{TxID: "tx-1", Kind: "text", ReceivedAt: 1770000000, SenderSigPub: attributionSignedKey},
		{TxID: "tx-2", Kind: "text", ReceivedAt: 1770000060},
		{TxID: "tx-3", Kind: "text", ReceivedAt: 1770000120},
	}
	signed, withheld, unattributed := attributionTally(msgs)
	if signed != 1 || withheld != 0 || unattributed != 2 {
		t.Fatalf("tally = signed %d withheld %d unattributed %d, want 1/0/2",
			signed, withheld, unattributed)
	}
	note := unattributedDeliveryNote(unattributed, withheld)
	if !strings.Contains(note, "2 of the message(s) above") {
		t.Fatalf("the note does not state the count:\n%s", note)
	}
	if !strings.Contains(note, "NO verified signer") {
		t.Fatalf("the note does not name what is missing:\n%s", note)
	}
}

func TestAFullySignedInboxAddsNoNote(t *testing.T) {
	// COUNTER-ARM. A clean inbox must stay quiet, or the note is noise and an
	// operator learns to ignore it -- warning noise is not a security control.
	msgs := []mailbox.Message{
		{TxID: "a", SenderSigPub: attributionSignedKey},
		{TxID: "b", SenderSigPub: strings.Repeat("b", 64)},
	}
	signed, withheld, unattributed := attributionTally(msgs)
	if signed != 2 || unattributed != 0 {
		t.Fatalf("tally = signed %d unattributed %d, want 2/0", signed, unattributed)
	}
	if note := unattributedDeliveryNote(unattributed, withheld); note != "" {
		t.Fatalf("a fully signed inbox produced a note:\n%s", note)
	}
}

func TestAWithheldSignerIsNotCountedAsUnattributed(t *testing.T) {
	// THE ERROR THIS PIN EXISTS TO PREVENT. sanitize() sets SignerWithheld then
	// blanks the key, so this shape was VERIFIED at delivery and de-identified
	// by policy. Counting it as unattributed accuses a record the mailbox
	// authenticated -- the same error printMessage's comment records being made
	// before, in the direction that blames the sender.
	msgs := []mailbox.Message{
		{TxID: "w", Sender: "", SenderSigPub: "", SignerWithheld: true},
	}
	_, withheld, unattributed := attributionTally(msgs)
	if unattributed != 0 {
		t.Fatalf("a withheld signer was counted as %d unattributed message(s)",
			unattributed)
	}
	if withheld != 1 {
		t.Fatalf("withheld = %d, want 1", withheld)
	}
	note := unattributedDeliveryNote(unattributed, withheld)
	if strings.Contains(note, "NO verified signer") {
		t.Fatalf("a withheld signer was described as unauthenticated:\n%s", note)
	}
	if !strings.Contains(note, "withheld") {
		t.Fatalf("the note does not say the signer was withheld:\n%s", note)
	}
}

func TestTheNoteSaysAPinCannotCoverTheseRows(t *testing.T) {
	// THE ACTIONABLE HALF. Sender pinning polices signed envelopes, so a record
	// with no signature is outside the mechanism. A note that says
	// "unauthenticated" without this leaves an operator believing arming a pin
	// would fix the remainder -- which is bar 1's residual, mis-signed.
	note := unattributedDeliveryNote(1, 0)
	if !strings.Contains(note, "sender pinning can never cover") {
		t.Fatalf("the note does not say a pin cannot cover these:\n%s", note)
	}
	if !strings.Contains(note, "native whisper") {
		t.Fatalf("the note does not name the DERO shape that produces this:\n%s",
			note)
	}
}

func TestTheTallyAgreesWithThePerRecordRenderer(t *testing.T) {
	// CROSS-SURFACE. `mailbox get` and `mailbox list` must not disagree about
	// the same record. The list speaks in aggregate; the per-record renderer is
	// the authority on each state, so every row classified here must produce the
	// matching sentence there.
	cases := []struct {
		msg  mailbox.Message
		want string
	}{
		{mailbox.Message{SenderSigPub: attributionSignedKey}, "signed by "},
		{mailbox.Message{SenderSigPub: "", SignerWithheld: true}, "withheld"},
		{mailbox.Message{SenderSigPub: ""}, "unsigned: no signature"},
	}
	for _, c := range cases {
		out := capturePrinted(t, func() { printMessage("", c.msg) })
		if !strings.Contains(out, c.want) {
			t.Fatalf("per-record renderer does not say %q:\n%s", c.want, out)
		}
	}
}

func TestTheBuiltBinaryStatesTheCountEndToEnd(t *testing.T) {
	// GUARD BY END-TO-END PATH, not by helper: this drives the real binary over
	// a real messages.log, so it fails if the list path stops calling the tally
	// AND if the tally starts miscounting. A helper-only arm would pass with the
	// note deleted from the command.
	dir := t.TempDir()
	log := filepath.Join(dir, "messages.log")
	var b strings.Builder
	for _, row := range []map[string]any{
		{"kind": "text", "txid": "tx-1", "sender": "dero1a",
			"sender_sig_pub": attributionSignedKey, "received_at": 1770000000,
			"size": 3, "text": "one"},
		{"kind": "text", "txid": "tx-2", "sender": "dero1b",
			"received_at": 1770000060, "size": 3, "text": "two"},
		{"kind": "text", "txid": "tx-3", "sender": "dero1c",
			"received_at": 1770000120, "size": 3, "text": "three"},
	} {
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(raw)
		b.WriteString("\n")
	}
	if err := os.WriteFile(log, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	exe := filepath.Join(t.TempDir(), "spore_e2e.exe")
	build := exec.Command("go", "build", "-o", exe, ".")
	build.Dir = "."
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("cannot build the binary in this environment: %v\n%s", err, out)
	}
	run := exec.Command(exe, "mailbox", "list", "-dir", dir)
	run.Dir = "."
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("mailbox list failed: %v\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, "2 of the message(s) above") {
		t.Fatalf("the shipped list states no unattributed count:\n%s", text)
	}
	if !strings.Contains(text, "NO verified signer") {
		t.Fatalf("the shipped list does not name what is missing:\n%s", text)
	}
}

// NEGATIVE CONTROL: the pre-fix source, read BY VALUE from the blob this fix
// replaced. It must lack the tally entirely, so no arm above could have passed
// on it.
const attributionPreFixBlob = "499b0e8e7a23bec3fbf2c5ba279fcb95f32cb7a7"

func TestControlThePreFixSourceHadNoAttributionTally(t *testing.T) {
	blob, err := exec.Command("git", "cat-file", "blob",
		attributionPreFixBlob).Output()
	if err != nil {
		t.Skipf("git cannot read the pre-fix blob here: %v", err)
	}
	source := string(blob)
	if source == "" {
		t.Fatal("the control's premise is gone: the pre-fix blob is empty")
	}
	if strings.Contains(source, "attributionTally") {
		t.Fatal("the pre-fix blob already has a tally; this control measures " +
			"something other than the defect")
	}
	if strings.Contains(source, "unattributedDeliveryNote") {
		t.Fatal("the pre-fix blob already has the note")
	}
	// The premise of the whole fix: the field existed and the LIST never read it
	// in aggregate. printMessage read it; the list path did not.
	if !strings.Contains(source, "SenderSigPub") {
		t.Fatal("the pre-fix blob does not mention SenderSigPub at all; this " +
			"control is reading the wrong file")
	}
}
