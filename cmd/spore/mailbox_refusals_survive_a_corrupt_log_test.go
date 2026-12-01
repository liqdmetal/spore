package main

// A MAILBOX THAT REFUSED MAIL *AND* COULD NOT READ ITS LOG REPORTED ONLY ONE OF
// THE TWO FACTS.
//
// `spore mailbox list` was taught (mailbox_corrupt_is_not_empty_test.go) that an
// empty inbox is not the same fact as a log nothing can open. It was taught
// separately (mailbox_arm_state_is_reported_test.go and the durable refusals
// work) that refusals must be stated rather than left in a counter nobody reads.
// Both rules were correct and they COLLIDED:
//
//	reportArmState(*dir)
//	if len(msgs) == 0 {
//	        if n := m.CorruptLogLines(); n > 0 {
//	                ... "no readable messages, but N log line(s) ..." ...
//	                return                  <-- refusals never stated
//	        }
//	        reportRefusals(m)
//	        fmt.Println("no messages")
//	        return
//	}
//	reportRefusals(m)
//
// MEASURED 2026-12-09 on this tree, a temp dir holding BOTH a durable
// refusals.json of {"sender_not_pinned":3} AND two unopenable log lines:
//
//	Count()        -> 0, err = nil
//	CorruptLogLines() -> 2
//	RefusalCounts()   -> map[sender_not_pinned:3]
//	RefusalRecordError() -> nil
//	`mailboxList` printed:
//	  no readable messages, but 2 log line(s) could not be decrypted or parsed
//	  and were skipped
//	  (the log is intact on disk; a wrong or rotated mailbox key produces this,
//	   and so does a partial write)
//
// and NOTHING about the three dropped payloads. Both facts were true, both are
// the operator's business, and their remedies are opposite: a refusal is
// ENFORCEMENT (pin that signer if you trust it, or ignore it — it was never
// yours), while a corrupt line is a key or partial-write problem. Whichever
// branch returned first decided which truth the operator got, and it was the
// louder one.
//
// THE FIX hoists reportRefusals above the empty/corrupt branch, so both facts are
// stated in one run. It is deliberately additive: every sentence the previous
// arms pinned is still printed, in the same order, for a mailbox that has only
// one of the two conditions.
//
// STRUCTURE. Every arm calls the shipping `mailboxList` and reads only stdout, so
// nothing here names a symbol the fix adds. The GUARD arms fail on the pre-fix
// tree by BEHAVIOUR (a stated fact absent from the output), which is what makes
// them load-bearing rather than name checks. The CONTROL arms pass on BOTH trees
// — they measure what the fix must not change — so a red control can never be
// mistaken for a guard, and no guard can be passed by deleting the corruption
// sentence to make room for the refusal line.
//
// There are TWO guards and they are labelled by measurement, not by intent: the
// corrupt-log-with-refusals arm, and the corrupt-log-with-an-UNREADABLE-record
// arm. Both failed pre-fix (measured by stashing the fix), so both are guards.
// The three real controls — corrupt alone, clean empty, populated inbox — passed
// pre-fix and must keep passing.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/mailbox"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// refusalTestDir mints a mailbox with a durable refusal record and returns its
// data dir. The counts go through the file the daemon actually writes, not the
// in-memory map, because the command under test opens its OWN Mailbox.
func refusalTestDir(t *testing.T, counts string) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := mailbox.Open(dir, nil); err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "refusals.json"),
		[]byte(counts), 0o600); err != nil {
		t.Fatalf("write refusals.json: %v", err)
	}
	return dir
}

// appendUnopenableLogLines writes lines that are neither decryptable nor valid
// JSON — what a partial write or a foreign key leaves behind.
func appendUnopenableLogLines(t *testing.T, dir string, lines ...string) {
	t.Helper()
	path := filepath.Join(dir, "messages.log")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	if _, err := f.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		f.Close()
		t.Fatalf("write log: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close log: %v", err)
	}
}

// listPrinted runs the real command and returns everything it printed.
func listPrinted(t *testing.T, dir string) string {
	t.Helper()
	return capturePrinted(t, func() { mailboxList([]string{"-dir", dir}) })
}

// TestARefusedMailboxWithACorruptLogStillNamesItsRefusals is THE GUARD.
//
// Pre-fix it prints the corruption sentence and returns, so the refusal line is
// absent and the assertion fails. It must fail there for a BEHAVIOURAL reason:
// three payloads were dropped for want of a pin, and the surface an operator
// checks first said nothing about them.
func TestARefusedMailboxWithACorruptLogStillNamesItsRefusals(t *testing.T) {
	dir := refusalTestDir(t, `{"sender_not_pinned":3}`)
	appendUnopenableLogLines(t, dir, "garbage-one", "garbage-two")

	out := listPrinted(t, dir)

	// The refusal must be stated: its total, its cause NAME, and the remedy.
	if !strings.Contains(out, "3 payload(s) were dropped") {
		t.Fatalf("a refused mailbox with a corrupt log did not state its refusals.\n"+
			"three payloads were dropped for want of a pin and this is the surface\n"+
			"the operator checks first. printed:\n%s", out)
	}
	if !strings.Contains(out, "sender_not_pinned=3") {
		t.Fatalf("the refusal CAUSE was not named; the counts are only useful if\n"+
			"the operator can tell enforcement from an outage. printed:\n%s", out)
	}
	if !strings.Contains(out, "a refusal is enforcement, not an outage") {
		t.Fatalf("the remedy line is missing, so enforcement reads as breakage. printed:\n%s", out)
	}

	// And the corruption must STILL be stated — the fix may not trade one truth
	// for the other. This is what stops "delete the corrupt branch" passing.
	if !strings.Contains(out, "2 log line(s) could not be decrypted or parsed") {
		t.Fatalf("the corrupt-log sentence disappeared; both facts must be stated.\nprinted:\n%s", out)
	}
}

// TestTheRefusalLineComesBeforeTheCorruptLogLine pins the ORDER, because the
// corrupt branch is the one that used to return early and the operator reads
// top-down. A fix that printed refusals after the corruption sentence would be
// strictly better than the defect but would still let the louder fact frame
// everything the operator reads next.
func TestTheRefusalLineComesBeforeTheCorruptLogLine(t *testing.T) {
	dir := refusalTestDir(t, `{"sender_not_pinned":3}`)
	appendUnopenableLogLines(t, dir, "garbage-one")

	out := listPrinted(t, dir)
	refusals := strings.Index(out, "payload(s) were dropped")
	corrupt := strings.Index(out, "log line(s) could not be decrypted")
	if refusals < 0 || corrupt < 0 {
		t.Fatalf("expected both facts, got:\n%s", out)
	}
	if refusals > corrupt {
		t.Fatalf("refusals printed AFTER the corrupt-log sentence; the early-return\n"+
			"branch still decided the order. printed:\n%s", out)
	}
}

// TestACorruptLogAloneStillSaysNoReadableMessages is a CONTROL: it passes on the
// pre-fix tree too. A mailbox with no refusal record must still get the
// corruption sentence and must NOT be told something was refused.
func TestACorruptLogAloneStillSaysNoReadableMessages(t *testing.T) {
	dir := t.TempDir()
	if _, err := mailbox.Open(dir, nil); err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}
	appendUnopenableLogLines(t, dir, "garbage-one", "garbage-two")

	out := listPrinted(t, dir)

	if !strings.Contains(out, "no readable messages, but 2 log line(s)") {
		t.Fatalf("the corrupt-log sentence is missing for a log-only case:\n%s", out)
	}
	if strings.Contains(out, "payload(s) were dropped") {
		t.Fatalf("a mailbox with NO refusal record claimed dropped payloads:\n%s", out)
	}
}

// TestACleanEmptyMailboxStillSaysNoMessages is a CONTROL: the byte-exact line
// two earlier arms pin. Nothing about this fix may disturb it.
func TestACleanEmptyMailboxStillSaysNoMessages(t *testing.T) {
	dir := t.TempDir()
	if _, err := mailbox.Open(dir, nil); err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}

	out := listPrinted(t, dir)

	if !strings.Contains(out, "no messages") {
		t.Fatalf("a clean empty mailbox stopped saying \"no messages\":\n%s", out)
	}
	if strings.Contains(out, "payload(s) were dropped") {
		t.Fatalf("a clean empty mailbox claimed dropped payloads:\n%s", out)
	}
	if strings.Contains(out, "log line(s) could not be decrypted") {
		t.Fatalf("a clean empty mailbox claimed corruption:\n%s", out)
	}
}

// TestRefusalsAreStillStatedForAPopulatedInbox is a CONTROL: the branch that
// already worked must keep working.
func TestRefusalsAreStillStatedForAPopulatedInbox(t *testing.T) {
	dir := refusalTestDir(t, `{"sender_not_pinned":2}`)
	m, err := mailbox.Open(dir, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	// Deliver one GENUINELY signed message so the list is non-empty and takes
	// the populated branch. This is the sibling's own pattern
	// (mailbox_privacy_signer_withheld_test.go) rather than a hand-rolled
	// Message, because only a real codec produces a record the list will print.
	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate sender key: %v", err)
	}
	send, err := secure.NewSendCodec(whisper.CanonicalCodec{}, alice.Priv, m.PublicKey())
	if err != nil {
		t.Fatalf("send codec: %v", err)
	}
	recv, err := secure.NewRecvCodec(whisper.CanonicalCodec{}, m.Key())
	if err != nil {
		t.Fatalf("recv codec: %v", err)
	}
	payload, err := send.EncodeText("hello")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	inc := chain.Incoming{TxID: "tx-refusal-1", Sender: "chain-says-alice",
		TopoHeight: 7, Payload: payload}
	msgs, err := m.Deliver(context.Background(), inc, recv,
		func(context.Context, [32]byte) ([]byte, error) {
			t.Fatal("a text whisper must not trigger a body fetch")
			return nil, nil
		})
	if err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d messages, want 1", len(msgs))
	}

	out := listPrinted(t, dir)

	if !strings.Contains(out, "2 payload(s) were dropped") {
		t.Fatalf("a populated inbox lost its refusal line:\n%s", out)
	}
}

// TestAnUnreadableRefusalRecordSurvivesACorruptLog is a SECOND GUARD, not a
// control, and it was mislabelled as one until the load-bearing check caught it.
//
// MEASURED 2026-12-09 by stashing the fix and running this file: this arm FAILS
// on the pre-fix tree, exactly like the headline guard. An unusable refusals.json
// beside unopenable log lines printed the corruption sentence and returned before
// reportRefusals, so the "refusals: UNKNOWN" line never appeared either -- the
// same early return swallowed BOTH facts. Labelling it a control would have let a
// reviewer read a red pre-fix run as "the control failed, blame the harness".
func TestAnUnreadableRefusalRecordSurvivesACorruptLog(t *testing.T) {
	dir := t.TempDir()
	if _, err := mailbox.Open(dir, nil); err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "refusals.json"),
		[]byte("{ this is not json"), 0o600); err != nil {
		t.Fatalf("write refusals.json: %v", err)
	}
	appendUnopenableLogLines(t, dir, "garbage-one")

	out := listPrinted(t, dir)

	if !strings.Contains(out, "refusals: UNKNOWN") {
		t.Fatalf("an unreadable refusal record did not report UNKNOWN:\n%s", out)
	}
	// And it must not be counted as "nothing refused".
	if strings.Contains(out, "0 payload(s) were dropped") {
		t.Fatalf("an unreadable record was rendered as zero refusals:\n%s", out)
	}
	// The corruption sentence must survive alongside it.
	if !strings.Contains(out, "log line(s) could not be decrypted") {
		t.Fatalf("the corrupt-log sentence was lost beside an UNKNOWN record:\n%s", out)
	}
}
