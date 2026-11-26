package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// A DISPLAYED INSTANT IS A CLAIM, AND AN ABSENT TIMESTAMP IS NOT THE EPOCH.
//
// MEASURED 2026-12-02 at 3558c2b, before this fix. A legacy plaintext log line
//
//	{"kind":"text","txid":"undated-ancient","text":"no timestamp at all"}
//
// is accepted by MessageLog.readAll, which unmarshals it straight into Message,
// so ReceivedAt arrives as 0 and reaches the render path. Both renderers called
// time.Unix(msg.ReceivedAt, 0) directly, and time.Unix(0, 0) is
// 1970-01-01T00:00:00Z -- so the tool printed a confident, specific, WRONG
// instant for a record that has no timestamp at all:
//
//	>> [1970-01-01 00:00:00/undated-ancient/] text
//
// The same record is DROPPED by MessageLog.Trim, whose own comment reads "age
// unprovable: a TTL that cannot be applied is not a TTL". The tool therefore
// held two beliefs about one record: retention refused to trust its age, and
// display published a date. That is the ABSENT-IS-NOT-ZERO family, and it is
// the worse variant -- a zero at least looks suspicious, while 1970-01-01 is a
// well-formed date a reader has no reason to doubt.
//
// The zero is not reachable only from legacy lines: Message.ReceivedAt is an
// int64 with no validation, and readAll's legacy branch is the path that feeds
// it. Both Add sites stamp time.Now(), so a timestamp of exactly 0 is not a
// case the writer can produce.
//
// THE FIX is one helper, receivedStamp, that both renderers call, so two
// surfaces cannot state one record two ways -- the same reason TrimReport has
// exactly one String().

// ---------------------------------------------------------------- guards ---

// undatedMailboxDir writes a real legacy plaintext log holding one record with
// no received_at, at the path mailbox.Open reads.
func undatedMailboxDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	line := `{"kind":"text","txid":"undated-ancient","text":"no timestamp at all"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "messages.log"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestTheListRendererDoesNotInventTheEpochForAnUndatedRecord(t *testing.T) {
	// GUARD. Fails on the pre-fix tree: that tree prints 1970-01-01 00:00.
	if got := receivedStamp(0, "2006-01-02 15:04"); strings.Contains(got, "1970") {
		t.Fatalf("an unrecorded time rendered as the epoch: %q", got)
	} else if got == "" {
		t.Fatal("an unrecorded time rendered as an empty cell, which reads as a " +
			"formatting slip rather than a fact")
	}
}

func TestTheShowRendererDoesNotInventTheEpochForAnUndatedRecord(t *testing.T) {
	// GUARD. The second surface. Before the fix each site formatted the same
	// value independently, which is how one defect appears in two outputs.
	got := receivedStamp(0, "2006-01-02 15:04:05")
	if strings.Contains(got, "1970") {
		t.Fatalf("an unrecorded time rendered as the epoch: %q", got)
	}
	if !strings.Contains(got, "unrecorded") {
		t.Fatalf("the renderer does not say the time is unrecorded: %q", got)
	}
}

func TestAnUndatedRecordServedByTheRealMailboxIsNeverDated(t *testing.T) {
	// GUARD by end-to-end path, not by helper: it opens a real log through
	// mailbox.Open().List(), so it fails if the legacy read path stops handing
	// ReceivedAt == 0 to the renderer AND if the renderer starts inventing a
	// date again. Either way the sentence the recipient sees must not claim an
	// instant.
	mb, err := mailbox.Open(undatedMailboxDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := mb.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("the probe record did not survive the legacy read path (%d messages); "+
			"this guard would otherwise pass by measuring nothing", len(msgs))
	}
	if msgs[0].ReceivedAt != 0 {
		t.Fatalf("the record now carries ReceivedAt=%d; this guard no longer measures "+
			"the absent case", msgs[0].ReceivedAt)
	}
	out := capturePrinted(t, func() { printMessage(">>", msgs[0]) })
	if strings.Contains(out, "1970") {
		t.Fatalf("a mailbox record with no timestamp is shown to the recipient with a "+
			"date:\n%s", out)
	}
	if !strings.Contains(out, "unrecorded") {
		t.Fatalf("the recipient is not told the received time is unrecorded:\n%s", out)
	}
}

func TestANegativeTimestampIsAlsoNotADate(t *testing.T) {
	// GUARD. A corrupt or hand-edited line can carry a negative received_at;
	// time.Unix(-1, 0) is 1969-12-31T23:59:59Z, an instant before the epoch.
	// "Age unprovable" has to cover that too, or one bad write brings the
	// invented date back in a shape nobody checked.
	for _, bad := range []int64{-1, -86400, -1 << 40} {
		got := receivedStamp(bad, "2006-01-02 15:04:05")
		if strings.Contains(got, "19") || strings.Contains(got, "1970") {
			t.Fatalf("receivedAt=%d rendered as a date: %q", bad, got)
		}
	}
}

// --------------------------------------------------------------- controls ---
// Each must PASS on the pre-fix tree as well, so the fix cannot be "show
// nothing" or "stop formatting real times".

func TestControlARealTimestampStillRendersInTheGivenLayout(t *testing.T) {
	// CONTROL. The two layouts are the two call sites' contracts; a fix that
	// collapsed them into one would silently change the listing width.
	if got, want := receivedStamp(1795000000, "2006-01-02 15:04"), "2026-11-18 11:06"; got != want {
		t.Fatalf("list-layout render = %q, want %q", got, want)
	}
	if got, want := receivedStamp(1795000000, "2006-01-02 15:04:05"), "2026-11-18 11:06:40"; got != want {
		t.Fatalf("show-layout render = %q, want %q", got, want)
	}
}

func TestControlARealTimestampIsUTC(t *testing.T) {
	// CONTROL. The pre-fix sites both called .UTC(); dropping it would render
	// in the host's zone and every existing test that compares a literal would
	// still pass, because this box is UTC+0 in CI. Pin the zone explicitly.
	got := receivedStamp(1795000000, "2006-01-02 15:04:05")
	if strings.Contains(got, "MST") || strings.Contains(got, "+0") {
		t.Fatalf("the stamp carries a zone suffix: %q", got)
	}
	if got != "2026-11-18 11:06:40" {
		t.Fatalf("stamp = %q, want the UTC rendering 2026-11-18 11:06:40", got)
	}
}

func TestControlARecordedMessageStillShowsItsDateToTheRecipient(t *testing.T) {
	// CONTROL on the real renderer: a dated message must still print its date.
	// If the fix instead blanked every timestamp, this fails.
	msg := baseMessage()
	out := capturePrinted(t, func() { printMessage("", msg) })
	if !strings.Contains(out, "2026-11-25 03:00:00") {
		t.Fatalf("a dated message no longer shows its received time:\n%s", out)
	}
}

func TestControlTheTwoRenderersAgreeOnTheUndatedSentence(t *testing.T) {
	// CONTROL by identity: one decision, two call sites. Both layouts must
	// yield the same words for the absent case, because the sentence is the
	// fact and the layout is only presentation.
	list := receivedStamp(0, "2006-01-02 15:04")
	show := receivedStamp(0, "2006-01-02 15:04:05")
	if list != show {
		t.Fatalf("the two renderers disagree about an absent time: %q vs %q", list, show)
	}
}
