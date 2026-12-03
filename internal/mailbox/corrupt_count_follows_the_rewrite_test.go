package mailbox

// A trim rewrote the log and left the in-memory corrupt count describing the
// file it had just destroyed.
//
// # THE MEASUREMENT, BEFORE ANY CODE CHANGED (blob b6fbea64)
//
// A `messages.log` holding three sealed-shaped lines that no key in force could
// open, trimmed with reclaim-unreadable ON (the operator explicitly asking for
// those lines to be removed):
//
//	before Trim            CorruptLines() = 3
//	TrimReport             "kept 0, ... corrupt 3, ... reclaimed 3 ..."
//	file bytes on disk     0
//	immediately after      CorruptLines() = 3      <- describes a file with no
//	                                                  lines in it at all
//
// `Trim` ends with a comment that reads "the log on disk has changed; only now
// do the in-memory views follow" and then updates four of them: index, undated,
// rotted, future. It does not touch `corrupt`, nor `legacy`, and both of those
// describe exactly what the rewrite just changed.
//
// # WHY IT SURVIVED, AND WHY IT IS STILL A DEFECT
//
// Every CLI surface that reads the counter (mailbox list, mailbox get) calls
// List() first, and List() -> All() -> readAllSplit() recomputes `corrupt` from
// the file. So the stale window is currently unobservable through the shipped
// verbs, and that is precisely why nobody fixed it: a stale value behind a
// self-correcting reader looks harmless until a caller reads the accessor
// first. `CorruptLines` documents itself as "how many undecryptable lines were
// skipped on the last full read" -- after a trim, the last full read predates a
// rewrite that deleted the lines it counted, so the accessor answers a question
// about a file that no longer exists.
//
// The same comment governs `l.legacy`, which had the same problem and no caller
// at all. A comment asserting behaviour the code does not perform is this
// repo's standing defect class; here the comment claimed ALL in-memory views
// follow the rewrite and the code maintained four of five.
//
// # THE FIX
//
// After the rename, the in-memory fields are set to what a fresh
// readAllSplit() of the file just written WOULD compute:
//
//   - unreadable lines written back verbatim are still corrupt (preserve)
//   - unreadable lines dropped are gone, so nothing is corrupt (reclaim)
//   - every surviving legacy plaintext line was re-sealed, so no legacy line
//     remains on disk
//
// `TrimReport` is deliberately untouched: it describes THE PASS, from the count
// readAllSplit made before the rewrite. Report and live state answer different
// questions and both must stay true. The counter-arm below pins that.
//
// # WHY EVERY ARM BELOW REACHES FOR REFLECTION
//
// Three other files in this package re-run `go test ./internal/mailbox/` with
// `-overlay` against an OLDER pre-fix `log.go` (blobs a5dfec6a and 57df543f) to
// prove their own controls bite. Under such a run this file must still COMPILE,
// because the overlay swaps the source beneath the whole package -- a build
// error there is not a failing control, it is no control at all. The oldest of
// those blobs has no `TrimReport.Reclaimed`, no `Preserved()` and no
// `SetReclaimUnreadable`. Naming any of them directly therefore breaks three
// unrelated arms.
//
// MEASURED 2026-12-11: the first draft of this file did exactly that and turned
// `TestThePreFixTreeCallsADestroyedPlaintextLineSealed`,
// `TestThePreFixTreeRetainsTheFutureRecordByValue` and
// `TestLegacyRewriteControlFailsOnThePrefixTree` red with compile errors, not
// verdicts. Hence `reclaimedOf` and `setReclaimUnreadable` below, which follow
// the convention `preservedOf`/`repairedOf`/`droppedOf` already established in
// a_preserved_line_is_not_a_recorded_loss_test.go.
//
// # THE CONTROL IS BY VALUE
//
// This file names only symbols that exist on the OLDEST overlaid tree -- OpenLog,
// Trim, CorruptLines, TrimReport -- plus reflection, so it COMPILES everywhere
// and fails by VALUE where the defect is present. Run with `go test -overlay`
// against blob b6fbea64 (the pre-fix log.go): the arm marked CONTROL-BITING
// fails, and it must.

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// sealedShapedGarbage is a base64 line long enough to look like a sealed record
// (nonce + ciphertext + tag) and short enough to never open under any key. Three
// of them is the shape the pre-fix measurement used.
const sealedShapedGarbage = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// corruptTrimFixture writes a log of `n` sealed-shaped unopenable lines and
// opens it with a key that is not the one they were written under.
func corruptTrimFixture(t *testing.T, n int, reclaim bool) (*MessageLog, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	body := ""
	for i := 0; i < n; i++ {
		body += sealedShapedGarbage + "\n"
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write corrupt log: %v", err)
	}
	l, err := OpenLog(path, key)
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	if reclaim {
		// setReclaim is the package's own reflective setter; it skips on a tree
		// that predates the control, which is the correct outcome there.
		setReclaim(t, l, true)
	}
	return l, path
}

// TestACorruptCountDoesNotOutliveTheLinesItCounted is THE GUARD, and the
// CONTROL-BITING arm: it must pass here and FAIL under overlay on b6fbea64.
func TestACorruptCountDoesNotOutliveTheLinesItCounted(t *testing.T) {
	now := time.Now()

	// RECLAIM ON: the lines are removed, so nothing on disk is corrupt.
	l, path := corruptTrimFixture(t, 3, true)
	before := l.CorruptLines()
	report, err := l.Trim(now, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	// The fixture must actually have had something to remove, or this arm
	// measures a trim with no work to do.
	if before != 3 {
		t.Fatalf("fixture did not present 3 corrupt lines before the trim (got %d), "+
			"so this arm cannot show the count going stale", before)
	}
	if got := reclaimedOf(t, report); got != 3 {
		t.Fatalf("the fixture did not reclaim 3 lines (Reclaimed=%d), so the pass "+
			"under test is not the destructive one: %q", got, report.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read trimmed log: %v", err)
	}
	if len(raw) != 0 {
		t.Fatalf("the trimmed log is %d bytes, not empty, so the premise of this "+
			"arm (every line was removed) does not hold", len(raw))
	}

	// THE GUARD: the live count must describe the live file.
	if after := l.CorruptLines(); after != 0 {
		t.Fatalf("the log on disk holds 0 bytes but CorruptLines() reports %d "+
			"undecryptable line(s). After a trim the user asked to reclaim, the "+
			"counter reports lines that no longer exist, and `Trim`'s own comment "+
			"claims every in-memory view follows the rewrite. report=%q",
			after, report.String())
	}
}

// TestAPreservedCorruptLineStaysCounted is the OTHER DIRECTION, and it is the
// arm that stops the fix from being "set the counter to zero and move on".
//
// With reclaim OFF the lines are written back verbatim, so the file still holds
// them and the count must still state them. A fix that always zeroed the field
// would pass the guard above and break this one.
func TestAPreservedCorruptLineStaysCounted(t *testing.T) {
	now := time.Now()
	l, path := corruptTrimFixture(t, 3, false)

	report, err := l.Trim(now, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if !preservedOf(report) {
		t.Fatalf("a preserve-mode trim over unopenable lines did not report "+
			"Preserved()=true, so the fixture is not the preserve case: %q",
			report.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read trimmed log: %v", err)
	}
	if len(raw) == 0 {
		t.Fatalf("preserve mode left an empty log, so the premise does not hold")
	}

	if after := l.CorruptLines(); after != 3 {
		t.Fatalf("the log still holds 3 unopenable line(s) but CorruptLines() "+
			"reports %d. A count that zeroes itself after a preserve-mode trim "+
			"tells the operator their key problem is gone when nothing was "+
			"removed. report=%q", after, report.String())
	}
}

// TestTheReportDescribesThePassNotTheFile is the counter-arm that keeps the fix
// from editing the wrong field.
//
// TrimReport is a record of what the pass DID, measured from the read that
// preceded the rewrite. It must keep reporting the 3 lines the pass read even
// when reclaim removes them, because those three lines are the event the report
// exists to describe. Changing the report to follow the file would erase the
// only record that three lines were destroyed.
func TestTheReportDescribesThePassNotTheFile(t *testing.T) {
	now := time.Now()
	l, _ := corruptTrimFixture(t, 3, true)

	report, err := l.Trim(now, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if report.Corrupt != 3 {
		t.Fatalf("the report says corrupt=%d for a pass that READ 3 unopenable "+
			"lines. The report describes the pass, not the file it left behind; "+
			"zeroing it here would destroy the only record of the destruction. "+
			"report=%q", report.Corrupt, report.String())
	}
	if got := reclaimedOf(t, report); got != 3 {
		t.Fatalf("reclaim counted %d of the 3 destroyed lines: %q",
			got, report.String())
	}
}

// TestTheAccessorIsWiredNotDeclared separates "wired to the file" from "set once
// from an earlier read".
//
// A counter that always read zero would pass the reclaim arm by accident and
// fail the preserve arm; a counter that always held its LAST READ value passes
// the preserve arm and fails the reclaim arm, which is exactly the pre-fix
// behaviour. This arm adds the case that catches a third mistake: a value
// resurrected from a previous pass.
func TestTheAccessorIsWiredNotDeclared(t *testing.T) {
	now := time.Now()
	l, _ := corruptTrimFixture(t, 3, true)

	if _, err := l.Trim(now, 30*24*time.Hour); err != nil {
		t.Fatalf("first Trim: %v", err)
	}
	if got := l.CorruptLines(); got != 0 {
		t.Fatalf("after the reclaim trim the count is %d, want 0", got)
	}
	// A second pass over the now-empty log. It has nothing to reclaim, and it
	// must not invent a count from the previous pass's read.
	report, err := l.Trim(now, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("second Trim: %v", err)
	}
	if got := l.CorruptLines(); got != 0 {
		t.Fatalf("a second trim over an empty log resurrected CorruptLines()=%d "+
			"with report=%q", got, report.String())
	}
	if report.Corrupt != 0 {
		t.Fatalf("the second pass read an empty log but reported corrupt=%d: %q",
			report.Corrupt, report.String())
	}
}
