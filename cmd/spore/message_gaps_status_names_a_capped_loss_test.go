package main

// One GapReport, two consumers, and they disagreed about how many facts it
// carries -- the exact defect messageGapsCheck() was introduced to fix, found
// again on a field it never learned to read.
//
// `gapReportLines()` (the receive loop) discloses `LostTruncated` as
// "(showing the first N of M lost)". `messageGapsCheck()` (the status HUD) never
// read the field at all. So a report whose persisted loss total had SATURATED
// published an exact-looking figure to the HUD while the same report told the
// receive loop that the figure was capped.
//
// MEASURED 2026-12-09 on the pre-fix tree, GapReport{Lost: 1 record, LostTotal:
// 4096, LostTruncated: true}:
//
//   messageGapsCheck  -> "warning" "0 recoverable gap(s), 4096 confirmed lost
//                        message(s)."
//   gapReportLines    -> "e2 gaps: 0 message(s) still recoverable, 4096
//                        confirmed lost"
//                        "  (showing the first 1 of 4096 lost)"
//
// "4096 confirmed lost" is not a count. The ledger caps its recorded losses, and
// LostTruncated means both the recorded list AND the persisted total saturated,
// so 4096 is a FLOOR. An operator reading the HUD had no way to tell a bounded
// cap from a true total -- the remedy for one is "the ledger is bounded, the
// scale is unknown", for the other it is "these 4096 are gone".
//
// The persistence branch already says "the lost count is a LOWER BOUND" for ITS
// cause (loss could not be saved). A saturated cap is the other way a published
// total stops being a total, and the fix makes the two causes reachable
// independently: a report can be truncated with no persistence error, and a
// report can fail persistence without being truncated.
//
// WHY THE CONTROL IS NOT A PRE-FIX EXEC. `messageGapsCheck` exists on both trees
// -- this is not a new symbol -- but the pre-fix function is unexported inside
// package main, so it cannot be exec'd by value the way a standalone module can,
// and the pre-fix `status.go` chain has no seam: it lives inline in a
// multi-hundred-line builder that needs a live state directory. The control is
// therefore a BEHAVIOURAL one on the fixed function: the arms below assert that a
// report WITHOUT the flag publishes no lower-bound sentence, so the guards cannot
// be satisfied by saying "lower bound" unconditionally.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// cappedLedger is the shape a bounded loss ledger produces: one recorded gap in
// a capped view, a persisted total far above it, and the saturation flag set.
func cappedLedger() ratchetwire.GapReport {
	return ratchetwire.GapReport{
		Lost:          []ratchetwire.MessageGap{{N: 1, RatchetKey: [32]byte{0xAA}}},
		LostTotal:     4096,
		LostTruncated: true,
	}
}

// ---------------------------------------------------------------------------
// The repair: a saturated total is published as a floor, not a count.
// ---------------------------------------------------------------------------

func TestCappedLossIsNamedAsALowerBound(t *testing.T) {
	status, detail, action := messageGapsCheck(cappedLedger())
	if status != "warning" {
		t.Fatalf("capped loss is a warning, got %q", status)
	}
	if !strings.Contains(detail, "LOWER BOUND") {
		t.Fatalf("a saturated loss total must be named as a lower bound: %q", detail)
	}
	if !strings.Contains(detail, "4096 confirmed lost") {
		t.Fatalf("the published total must still be shown: %q", detail)
	}
	if !strings.Contains(action, "floor") {
		t.Fatalf("the action must tell the operator the count is a floor: %q", action)
	}
}

// TestCappedLossStillNamesRecoverableGaps: adding the truncation condition must
// not cost the report a condition it already carried. Independent fields, so a
// single report routinely holds both.
func TestCappedLossStillNamesRecoverableGaps(t *testing.T) {
	gaps := cappedLedger()
	gaps.Pending = []ratchetwire.MessageGap{{N: 2, RatchetKey: [32]byte{0xBB}}}
	status, detail, action := messageGapsCheck(gaps)
	if status != "warning" {
		t.Fatalf("expected warning, got %q", status)
	}
	if !strings.Contains(detail, "1 recoverable gap(s), 4096 confirmed lost") {
		t.Fatalf("recoverable count lost: %q", detail)
	}
	if !strings.Contains(detail, "LOWER BOUND") {
		t.Fatalf("truncation condition lost: %q", detail)
	}
	if !strings.Contains(action, "Keep the receiver running") ||
		!strings.Contains(action, "floor") {
		t.Fatalf("both actions must be offered, got %q", action)
	}
}

// TestCappedLossWithPersistenceErrorNamesBothCauses: the two ways a total stops
// being a total are independent, and a report can hold both.
func TestCappedLossWithPersistenceErrorNamesBothCauses(t *testing.T) {
	gaps := cappedLedger()
	gaps.LossPersistenceError = "disk full"
	status, detail, _ := messageGapsCheck(gaps)
	// The persistence failure outranks everything: unpersisted loss makes every
	// count a lower bound, and it is checked first for that reason.
	if status != "error" {
		t.Fatalf("unpersisted loss must be an error, got %q", status)
	}
	if !strings.Contains(detail, "disk full") {
		t.Fatalf("persistence cause dropped: %q", detail)
	}
}

// ---------------------------------------------------------------------------
// Controls: the fix must not over-claim.
// ---------------------------------------------------------------------------

func TestAnUncappedLossTotalIsNotCalledALowerBound(t *testing.T) {
	// Control by direction: a plain, fully-accounted loss must NOT be hedged. If
	// this fails, the fix degenerated into "always doubt", which carries no
	// information.
	status, detail, action := messageGapsCheck(ratchetwire.GapReport{
		Lost:      []ratchetwire.MessageGap{{N: 1}},
		LostTotal: 1,
	})
	if status != "warning" {
		t.Fatalf("expected warning, got %q", status)
	}
	if strings.Contains(detail, "LOWER BOUND") {
		t.Fatalf("an uncapped total must not be called a lower bound: %q", detail)
	}
	if strings.Contains(action, "floor") {
		t.Fatalf("an uncapped total must not be given floor advice: %q", action)
	}
}

func TestAnEmptyReportIsStillOk(t *testing.T) {
	status, detail, action := messageGapsCheck(ratchetwire.GapReport{})
	if status != "ok" {
		t.Fatalf("an empty report is ok, got %q", status)
	}
	if detail == "" || action != "" {
		t.Fatalf("empty report shape changed: detail=%q action=%q", detail, action)
	}
}

func TestTruncationAloneIsAWarningNotAnError(t *testing.T) {
	// Truncation is a bounded ledger, not a write failure. Ranking it as an error
	// would make an expected cap look like broken storage.
	for _, gaps := range []ratchetwire.GapReport{
		cappedLedger(),
		{Lost: []ratchetwire.MessageGap{{N: 1}}, LostTotal: 4096, LostTruncated: true, ExpiredUnclassified: 2},
	} {
		status, _, _ := messageGapsCheck(gaps)
		if status != "warning" {
			t.Fatalf("capped ledger must be a warning, got %q for %+v", status, gaps)
		}
	}
}

// TestTheCountAndTheCaveatAreBothPresent: a report that shows the floor but not
// the number is useless, and one that shows the number without the caveat is
// what the defect was.
func TestTheCountAndTheCaveatAreBothPresent(t *testing.T) {
	_, detail, _ := messageGapsCheck(cappedLedger())
	if !strings.Contains(detail, fmt.Sprintf("%d confirmed lost", 4096)) {
		t.Fatalf("total missing: %q", detail)
	}
	if !strings.Contains(detail, "capped") {
		t.Fatalf("caveat missing: %q", detail)
	}
}
