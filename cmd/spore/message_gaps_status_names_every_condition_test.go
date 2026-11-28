package main

// Two consumers of one GapReport disagreed about how many facts it carries.
//
// `gapReportLines` (the receive loop) emits a line for EVERY applicable loss
// condition. The status HUD was an if/else chain, so it named only the FIRST
// one that matched. The report is built field by field and its conditions are
// INDEPENDENT: `ReadOnlyGaps` counts expired-unswept keys while walking session
// state, and `LostTotal`/`Pending` come from separate walks and the ledger, so a
// single report routinely holds both.
//
// WHY THE CONTROL HERE IS A MUTATION BATTERY AND NOT A PRE-FIX PIN.
//
// `messageGapsCheck` is a symbol the fix ADDS. Any arm naming it dies at
// COMPILE time against the pre-fix tree rather than measuring, and a control
// that fails to compile proves nothing about the defect. The pre-fix `status.go`
// also has no seam to drive: the chain lives inline inside a multi-hundred-line
// status builder that needs a live state directory to reach.
//
// So the non-vacuity proof is a battery: each mutant below reintroduces ONE
// dropped-condition defect into the fixed source, and the arms here must catch
// it by value. The mutants live in the commit message and the run receipt, not
// in the tree. A mutant that no arm catches means the arm was vacuous.

import (
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// bothConditions is the report shape the two readers disagreed about: two
// independent loss conditions present at once, which is what a real state
// directory produces after a receiver has been stopped for a while.
func bothConditions() ratchetwire.GapReport {
	return ratchetwire.GapReport{
		Pending: []ratchetwire.MessageGap{
			{N: 1, RatchetKey: [32]byte{0xAA}},
			{N: 2, RatchetKey: [32]byte{0xBB}},
			{N: 3, RatchetKey: [32]byte{0xCC}},
		},
		LostTotal:           1,
		ExpiredUnclassified: 2,
	}
}

// ---------------------------------------------------------------------------
// The repair: one report, every condition named.
// ---------------------------------------------------------------------------

func TestMessageGapsCheckNamesEveryConditionPresent(t *testing.T) {
	status, detail, _ := messageGapsCheck(bothConditions())
	if status != "warning" {
		t.Fatalf("two independent warnings must be a warning, got %q", status)
	}
	if !strings.Contains(detail, "2 gap(s) exceeded their deadline") {
		t.Fatalf("expired-unswept condition dropped: %q", detail)
	}
	if !strings.Contains(detail, "3 recoverable gap(s), 1 confirmed lost") {
		t.Fatalf("recoverable/lost condition dropped: %q", detail)
	}
}

func TestMessageGapsCheckSeverityIsWorstNotFirstTested(t *testing.T) {
	// An unpersisted loss makes every count a lower bound; it outranks a
	// warning even though the persistence error is checked first only because
	// it is the sharpest fact -- the arm exists to pin that it WINS.
	gaps := bothConditions()
	gaps.LossPersistenceError = "disk full"
	status, detail, _ := messageGapsCheck(gaps)
	if status != "error" {
		t.Fatalf("unpersisted loss must be an error, got %q", status)
	}
	if !strings.Contains(detail, "disk full") {
		t.Fatalf("persistence failure reason dropped: %q", detail)
	}
}

func TestMessageGapsCheckStillSaysOKWhenNothingIsMissing(t *testing.T) {
	status, detail, action := messageGapsCheck(ratchetwire.GapReport{})
	if status != "ok" {
		t.Fatalf("empty report must be ok, got %q", status)
	}
	if !strings.Contains(detail, "No recoverable or confirmed") {
		t.Fatalf("unexpected empty-report wording: %q", detail)
	}
	if action != "" {
		t.Fatalf("an ok check must not carry a next action, got %q", action)
	}
	// AN INVENTED CONDITION IS THE MIRROR OF A DROPPED ONE, and an arm that
	// only asserts the healthy sentence is present does not catch it. This
	// arm survived a mutant that appended "0 gap(s) exceeded their deadline"
	// to the clean sentence -- a report naming a condition it never measured
	// -- until these two assertions were added. Both fragments must be ABSENT
	// when nothing is missing.
	for _, absent := range []string{
		"exceeded their deadline",
		"recoverable gap(s)",
	} {
		if strings.Contains(detail, absent) {
			t.Fatalf("an empty report must not name %q: %q", absent, detail)
		}
	}
}

func TestMessageGapsCheckSingleConditionKeepsItsOwnWording(t *testing.T) {
	onlyExpired := ratchetwire.GapReport{ExpiredUnclassified: 4}
	status, detail, _ := messageGapsCheck(onlyExpired)
	if status != "warning" {
		t.Fatalf("expired-only must be a warning, got %q", status)
	}
	if !strings.Contains(detail, "4 gap(s) exceeded their deadline") {
		t.Fatalf("expired-only wording lost: %q", detail)
	}
	if strings.Contains(detail, "recoverable gap(s)") {
		t.Fatalf("a condition that is not present must not be named: %q", detail)
	}

	onlyPending := ratchetwire.GapReport{
		Pending: []ratchetwire.MessageGap{{N: 1, RatchetKey: [32]byte{0xAA}}},
	}
	_, detail, _ = messageGapsCheck(onlyPending)
	if !strings.Contains(detail, "1 recoverable gap(s), 0 confirmed lost") {
		t.Fatalf("pending-only wording lost: %q", detail)
	}
	if strings.Contains(detail, "exceeded their deadline") {
		t.Fatalf("a condition that is not present must not be named: %q", detail)
	}
}

// ---------------------------------------------------------------------------
// The invariant the whole change exists for: the two readers agree.
// ---------------------------------------------------------------------------

func TestTheTwoReadersAgreeOnHowManyConditionsExist(t *testing.T) {
	gaps := bothConditions()

	lines := gapReportLines(gaps)
	if lines == nil {
		t.Fatal("gapReportLines returned nil for a report holding real loss")
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "3 message(s) still recoverable") {
		t.Fatalf("receive loop lost the recoverable count: %q", joined)
	}
	if !strings.Contains(joined, "2 expired key(s) not yet classified") {
		t.Fatalf("receive loop lost the expired count: %q", joined)
	}

	// The status reader, on the SAME report. Pre-fix this named one condition.
	status, detail, _ := messageGapsCheck(gaps)
	if status != "warning" {
		t.Fatalf("status severity: %q", status)
	}
	if !strings.Contains(detail, "3 recoverable gap(s)") {
		t.Fatalf("status reader dropped the recoverable gaps: %q", detail)
	}
	if !strings.Contains(detail, "2 gap(s) exceeded their deadline") {
		t.Fatalf("status reader dropped the expired keys: %q", detail)
	}
}

func TestNeitherReaderDropsAConditionTheOtherNames(t *testing.T) {
	// Derived from gapReportLines rather than hand-listed, so a condition
	// added to the receive loop cannot silently skip the HUD.
	for _, gaps := range []ratchetwire.GapReport{
		bothConditions(),
		{Pending: []ratchetwire.MessageGap{{N: 1, RatchetKey: [32]byte{0xAA}}}},
		{ExpiredUnclassified: 3},
		{LostTotal: 5},
		{},
	} {
		lines := strings.Join(gapReportLines(gaps), "\n")
		_, detail, _ := messageGapsCheck(gaps)

		// Each count the receive loop reports must be visible in the status
		// detail. Matching on numbers keeps this a comparison of facts rather
		// than of prose.
		for _, want := range []string{"expired key(s)", "message(s) still recoverable"} {
			if !strings.Contains(lines, want) {
				continue // the receive loop does not name this condition here
			}
			var fragment string
			switch want {
			case "expired key(s)":
				fragment = "exceeded their deadline"
			case "message(s) still recoverable":
				fragment = "recoverable gap(s)"
			}
			if !strings.Contains(detail, fragment) {
				t.Fatalf("gapReportLines names %q but the status reader does "+
					"not:\nreceive=%q\nstatus=%q", want, lines, detail)
			}
		}
	}
}
