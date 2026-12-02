package main

import (
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// ---------------------------------------------------------------------------
// P0-5 on the DAEMON side, which is where the loss was actually invisible.
//
// Before this change both reapers trimmed on the reap cadence and reported the
// pass badly:
//
//	mailbox run   printed a line ONLY when corrupt lines were found, so a trim
//	              that aged out every message printed nothing;
//	mailbox host  printed NOTHING at all unless the trim errored -- and this is
//	              the Model-B path, where the operator serves many mailboxes and
//	              never sees a user's device.
//
// trimAlertLine is the single decision about whether a pass is worth a line and
// the single rendering of it, so both daemons cannot describe one event two
// ways, and the decision is testable without reading a goroutine.
// ---------------------------------------------------------------------------

func TestTrimAlertLineIsSilentOnlyWhenNothingWasLost(t *testing.T) {
	silent := []mailbox.TrimReport{
		{},        // empty pass
		{Kept: 7}, // kept everything, dropped nothing
		{Kept: 0}, // nothing to do
		{Kept: 3, Rotted: 0, Undated: 0, Corrupt: 0},
	}
	for _, rep := range silent {
		if line := trimAlertLine("mailbox:", rep); line != "" {
			t.Fatalf("a pass that lost nothing produced a log line: %q (rep=%+v)", line, rep)
		}
	}

	loud := []mailbox.TrimReport{
		{Kept: 0, Rotted: 12},             // the whole mailbox aged out
		{Kept: 4, Undated: 1},             // age unprovable, therefore not retained
		{Kept: 2, Corrupt: 3, Dropped: 3}, // garbage: nothing could recover it, so it went
		// A wrong or rotated log key. NOTHING was destroyed and nothing was
		// rewritten, and this must still be loud: it is the most urgent thing a
		// mailbox can report. It used to be loud only by accident, because
		// Corrupt counted these lines and Lost() read Corrupt.
		{Kept: 2, Corrupt: 3, Unreadable: 3},
	}
	for _, rep := range loud {
		line := trimAlertLine("mailbox:", rep)
		if line == "" {
			t.Fatalf("a pass that destroyed records logged NOTHING (rep=%+v); "+
				"silence must mean 'nothing was lost', never 'we did not look'", rep)
		}
		if !strings.Contains(line, "kept ") || !strings.Contains(line, "rotted ") {
			t.Fatalf("trim log line %q does not state both what survived and what "+
				"was destroyed", line)
		}
	}
}

// TestTrimAlertLineAgedOutMailboxIsDistinguishableFromAnEmptyOne is the guard
// stated as the operator's question: can a service operator tell a mailbox that
// just had its entire history deleted from one that was already empty?
func TestTrimAlertLineAgedOutMailboxIsDistinguishableFromAnEmptyOne(t *testing.T) {
	agedOut := trimAlertLine("mailbox host: [alice]", mailbox.TrimReport{Kept: 0, Rotted: 40})
	empty := trimAlertLine("mailbox host: [bob]", mailbox.TrimReport{Kept: 0})

	if agedOut == "" {
		t.Fatalf("a hosted mailbox that aged out 40 messages produced no log line")
	}
	if empty != "" {
		t.Fatalf("an empty mailbox produced a log line: %q", empty)
	}
	if agedOut == empty {
		t.Fatalf("the two events are indistinguishable in the log: %q", agedOut)
	}
	if !strings.Contains(agedOut, "alice") {
		t.Fatalf("the hosted log line does not name the mailbox, so an operator "+
			"serving many users cannot tell whose history went: %q", agedOut)
	}
	if !strings.Contains(agedOut, "40") {
		t.Fatalf("the hosted log line does not state the loss count: %q", agedOut)
	}
}

// TestTrimAlertLineCarriesTheUndatedExplanation guards the one loss whose cause
// is not obvious to an operator, so the line cannot be read as a bug report.
func TestTrimAlertLineCarriesTheUndatedExplanation(t *testing.T) {
	line := trimAlertLine("mailbox:", mailbox.TrimReport{Kept: 1, Undated: 2})
	if !strings.Contains(line, "age is unknown") {
		t.Fatalf("undated drops are logged without saying why: %q", line)
	}
}
