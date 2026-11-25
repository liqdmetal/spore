package mailbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// P0-5, third pass: a rot pass must state what it DESTROYED, not only what it
// kept.
//
// Before this change a trim handed back one number, the kept COUNT. Two very
// different events produced the same one:
//
//	trim a log holding 12 messages that have all aged past the TTL -> kept 0
//	trim an empty log                                             -> kept 0
//
// The first destroyed the mailbox; the second did nothing. Nothing in the
// return value, and nothing in either daemon's log line, told them apart. The
// local mailbox printed a line ONLY when corrupt lines were found, and the
// hosted daemon printed nothing at all unless the trim errored.
//
// mailbox.UndatedDropped documented itself as "a health signal for the daemon
// log: silence here must mean 'nothing undated', never 'we did not look'" and
// had ZERO production callers, so the silence meant neither of those things: it
// meant nobody asked. A count nobody displays is the same defect as a guard
// nobody calls.
//
// These guards drive the CONSEQUENCE -- the information a caller holds after
// the pass -- rather than the new type, because on the pre-fix tree the old
// signature cannot express the claim at all (see the note at the bottom).
// ---------------------------------------------------------------------------

// TestTrimDistinguishesAgedOutLogFromEmptyLog is the core guard: the two events
// that used to be indistinguishable must now be distinguishable.
func TestTrimDistinguishesAgedOutLogFromEmptyLog(t *testing.T) {
	now := time.Now()

	// (a) a log whose every message is older than the TTL
	agedOut, _ := newTestLog(t)
	for _, m := range []Message{
		msg("ancient-a", "gone", now.Add(-DefaultLogTTL-time.Hour).Unix()),
		msg("ancient-b", "gone too", now.Add(-2*DefaultLogTTL).Unix()),
	} {
		if err := agedOut.Add(m); err != nil {
			t.Fatal(err)
		}
	}
	agedRep, err := agedOut.Trim(now, DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}

	// (b) an empty log: nothing to do
	empty, _ := newTestLog(t)
	emptyRep, err := empty.Trim(now, DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("aged-out log: %s", agedRep)
	t.Logf("empty log   : %s", emptyRep)

	if agedRep.Kept != 0 || emptyRep.Kept != 0 {
		t.Fatalf("both logs should retain nothing; got aged=%d empty=%d",
			agedRep.Kept, emptyRep.Kept)
	}
	if agedRep == emptyRep {
		t.Fatalf("a trim that destroyed 2 messages reports identically to a trim "+
			"that had no work to do (%s) -- the operator cannot tell a working "+
			"retention policy from one that just deleted the mailbox", agedRep)
	}
	if agedRep.Rotted != 2 {
		t.Fatalf("aged-out trim counted %d rotted messages, want 2: %s",
			agedRep.Rotted, agedRep)
	}
	if !agedRep.Lost() {
		t.Fatalf("aged-out trim reports Lost()=false despite dropping 2 messages")
	}
	if emptyRep.Lost() {
		t.Fatalf("empty trim reports Lost()=true: %s", emptyRep)
	}
}

// TestTrimReportsUndatedLossWithoutBeingAsked guards the counter that existed
// but had no production caller.
func TestTrimReportsUndatedLossWithoutBeingAsked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	legacy := `{"kind":"text","txid":"undated-ancient","text":"no timestamp at all"}` + "\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := OpenLog(path, testLogKey(t))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rep, err := l.Trim(now, DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("undated trim: %s", rep)
	if rep.Undated != 1 {
		t.Fatalf("trim report counted %d undated drops, want 1: %s", rep.Undated, rep)
	}
	if !rep.Lost() {
		t.Fatalf("a trim that dropped an undated message reports Lost()=false")
	}
	// The same number must be reachable without the report too, so a caller
	// holding only the log is not blind -- the pre-fix bug was that nothing
	// ever asked.
	if got := l.UndatedDropped(); got != 1 {
		t.Fatalf("UndatedDropped() = %d after trim, want 1", got)
	}
}

// TestTrimReportsCorruptLoss guards the one loss the old local daemon DID
// report, so the change cannot silently drop that signal.
func TestTrimReportsCorruptLoss(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	// Neither a sealed line nor valid JSON: unreadable.
	if err := os.WriteFile(path, []byte("not-json-not-sealed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := OpenLog(path, testLogKey(t))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("corrupt trim: %s", rep)
	if rep.Corrupt != 1 {
		t.Fatalf("trim report counted %d corrupt lines, want 1: %s", rep.Corrupt, rep)
	}
	if !rep.Lost() {
		t.Fatalf("a trim that skipped a corrupt line reports Lost()=false")
	}
}

// TestTrimReportStringStatesEveryCountIncludingZero guards the rendering. A
// report that omits a zero count makes "0" and "not measured" look the same,
// which is the ABSENT-vs-ZERO defect one layer down.
func TestTrimReportStringStatesEveryCountIncludingZero(t *testing.T) {
	var zero TrimReport
	rendered := zero.String()
	for _, field := range []string{"kept 0", "rotted 0", "undated 0", "corrupt 0"} {
		if !strings.Contains(rendered, field) {
			t.Fatalf("empty report %q does not state %q; every count must appear "+
				"even when zero so a zero cannot be read as unmeasured", rendered, field)
		}
	}
	if zero.Lost() {
		t.Fatalf("an empty report claims a loss")
	}

	// The undated case must explain WHY it drops, because dropping the oldest
	// records on disk is exactly what a retention policy exists to avoid doing
	// by accident.
	explained := TrimReport{Kept: 1, Undated: 3}.String()
	if !strings.Contains(explained, "undated") ||
		!strings.Contains(explained, "age is unknown") {
		t.Fatalf("undated loss is reported without saying why it is a loss: %q", explained)
	}
}

// TestMailboxTrimLogHandsBackTheLoss is the integration guard: the caller-facing
// API a daemon actually uses must carry the loss, not just the count.
func TestMailboxTrimLogHandsBackTheLoss(t *testing.T) {
	dir := t.TempDir()
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := m.log.Add(msg("stale", "ancient", now.Add(-DefaultLogTTL-time.Hour).Unix())); err != nil {
		t.Fatal(err)
	}
	if err := m.log.Add(msg("fresh", "recent", now.Unix())); err != nil {
		t.Fatal(err)
	}
	rep, err := m.TrimLog(now)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("mailbox trim: %s", rep)
	if rep.Kept != 1 || rep.Rotted != 1 {
		t.Fatalf("TrimLog reported kept=%d rotted=%d, want 1 and 1: %s",
			rep.Kept, rep.Rotted, rep)
	}
	if !rep.Lost() {
		t.Fatalf("TrimLog dropped a rotted message and reports Lost()=false")
	}
}

// ---------------------------------------------------------------------------
// WHY THERE IS NO PRE-FIX RUN OF THESE GUARDS
//
// On the pre-fix tree Trim returned (int, error) and TrimLog returned
// (int, error). A guard that named .Rotted or .Undated would fail there with a
// COMPILE ERROR, which bounds no behaviour at all -- the same trap recorded for
// the earlier undated pin in log_test.go. The claim being made is about the
// INFORMATION a caller holds, and the old signature cannot hold it. So the
// negative control for this file is a mutation battery: each mutant reverts one
// half of the fix (the rotted counter, the undated counter, the Lost()
// predicate, the always-state-zero rendering) and exactly the guards above
// redden while the rest stay green.
// ---------------------------------------------------------------------------
