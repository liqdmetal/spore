package main

// A loss picture that newly SATURATES its ledger was deduped away and never
// printed, because the receive loop's change-note read four of the five loss
// facts.
//
// THE MEASUREMENT, BEFORE ANY CODE CHANGED (2f721d8a)
// ---------------------------------------------------
// cmd/spore/e2cmd.go built its dedup key from four facts:
//
//	note := fmt.Sprintf("%d/%d/%d/%t", len(r.Pending), r.LostTotal,
//		r.ExpiredUnclassified, r.LossPersistenceError != "")
//
// and the comment directly above it claimed "The change-note covers all five
// loss facts, not two". LostTruncated was the fifth, and it is the worst one to
// omit: it is the field that says the published total has stopped being a total.
// Rendering that pre-fix format over the two reports below gives the SAME string,
// so the second — where "these 4096 are gone" became "AT LEAST 4096 are gone" —
// was silently dropped as already-seen:
//
//	report A  LostTotal 4096, LostTruncated false  ->  "0/4096/0/false"
//	report B  LostTotal 4096, LostTruncated true   ->  "0/4096/0/false"   SAME
//
// The count did not move; its MEANING did. A dedup key that tracks only counts
// cannot see that, which is why the fix moved the key into gapChangeNote() and
// gave LostTruncated its own slot.
//
// WHY THIS FILE COMPILES ON BOTH TREES
// ------------------------------------
// The guard arms read gapChangeNote(), which the fix ADDS — so this file is
// listed in stubOnlyForOverlay and replaced with an empty package when the
// pinned pre-fix blob is compiled. The control arm calls no pre-fix function: it
// reads the pre-fix format string out of the pinned blob and applies that blob's
// own four arguments, so it renders the artefact rather than today's code
// pretending to be yesterday's.

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// preFixE2CmdSHA is cmd/spore/e2cmd.go as committed before this fix, addressed
// as a BLOB — a blob has no tree, so `git show <sha>:<path>` does not apply.
const preFixE2CmdSHA = "2f721d8ab6482554a8547aa3c081656ef874d28c"

// exactReport and saturatedReport differ only in what the number MEANS.
func exactReport() ratchetwire.GapReport {
	return ratchetwire.GapReport{LostTotal: 4096, LostTruncated: false}
}

func saturatedReport() ratchetwire.GapReport {
	return ratchetwire.GapReport{LostTotal: 4096, LostTruncated: true}
}

// preFixNoteFormat extracts the change-note format string from the pinned
// pre-fix blob. Reading it from the blob rather than retyping it here means the
// control cannot drift from the code it represents.
func preFixNoteFormat(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "-C", gapNoteRepoRoot(t), "cat-file", "blob", preFixE2CmdSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixE2CmdSHA, err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "note := fmt.Sprintf(") {
			continue
		}
		start := strings.Index(trimmed, "\"")
		if start < 0 {
			continue
		}
		rest := trimmed[start+1:]
		end := strings.Index(rest, "\"")
		if end < 0 {
			continue
		}
		return rest[:end]
	}
	t.Fatalf("no change-note format found in pre-fix blob %s", preFixE2CmdSHA)
	return ""
}

// TestThePreFixChangeNoteCollapsesAnExactCountAndALowerBound is the CONTROL: it
// renders the pre-fix artefact and shows it CANNOT tell the two reports apart.
// If this ever stops colliding, the guard below is measuring a phantom.
func TestThePreFixChangeNoteCollapsesAnExactCountAndALowerBound(t *testing.T) {
	format := preFixNoteFormat(t)

	// The pre-fix format has exactly four verbs and only one boolean. Asserting
	// the shape keeps this control honest: if the blob ever gained the fifth
	// fact, the collision below would be impossible and this arm would be
	// measuring something else entirely.
	if verbs := strings.Count(format, "%"); verbs != 4 {
		t.Fatalf("pre-fix change-note has %d verbs, expected the measured 4: %q", verbs, format)
	}
	if bools := strings.Count(format, "%t"); bools != 1 {
		t.Fatalf("pre-fix change-note has %d boolean verbs, expected the measured 1: %q", bools, format)
	}

	render := func(r ratchetwire.GapReport) string {
		// The pre-fix call's own argument order and arity.
		return fmt.Sprintf(format, len(r.Pending), r.LostTotal,
			r.ExpiredUnclassified, r.LossPersistenceError != "")
	}
	a, b := render(exactReport()), render(saturatedReport())
	if a != b {
		t.Fatalf("pre-fix note already distinguished the two reports (%q vs %q); the fix is not load-bearing", a, b)
	}
	if !strings.Contains(a, "4096") {
		t.Fatalf("the two colliding renders do not even carry the count, so the fixture is wrong: %q", a)
	}
}

// TestASaturatedLedgerIsNewNews drives the real guard: the same numbers with the
// cap newly reached must produce a DIFFERENT key, or the operator is never told.
func TestASaturatedLedgerIsNewNews(t *testing.T) {
	if gapChangeNote(exactReport()) == gapChangeNote(saturatedReport()) {
		t.Fatalf("gapChangeNote collapsed an exact count and a saturated lower bound: %q",
			gapChangeNote(saturatedReport()))
	}
}

// TestTheChangeNoteStillMovesOnEveryOtherFact keeps the fix from being narrowed:
// each of the five facts must still change the key on its own.
func TestTheChangeNoteStillMovesOnEveryOtherFact(t *testing.T) {
	base := gapChangeNote(ratchetwire.GapReport{})
	cases := map[string]ratchetwire.GapReport{
		"pending":   {Pending: make([]ratchetwire.MessageGap, 1)},
		"lostTotal": {LostTotal: 3},
		"expired":   {ExpiredUnclassified: 7},
		"persist":   {LossPersistenceError: "disk full"},
		"truncated": {LostTruncated: true},
	}
	for name, report := range cases {
		if note := gapChangeNote(report); note == base {
			t.Errorf("%s did not change the change-note (still %q)", name, note)
		}
	}
}

// TestTwoDifferentFactsDoNotShareADedupKey guards the failure a wider key
// invites: packing facts into one string so loosely that distinct pictures
// collide at a different pair of values.
func TestTwoDifferentFactsDoNotShareADedupKey(t *testing.T) {
	if gapChangeNote(ratchetwire.GapReport{LostTotal: 1}) ==
		gapChangeNote(ratchetwire.GapReport{ExpiredUnclassified: 1}) {
		t.Fatalf("a lost total and an expired key share a dedup key")
	}
}

// TestTheReceiveLoopUsesTheSharedNote keeps the guard from being bypassed: the
// loop must call gapChangeNote(), and no private format-based note may survive
// beside it. Without this, someone could restore the old four-verb literal and
// every arm above would still pass.
func TestTheReceiveLoopUsesTheSharedNote(t *testing.T) {
	uses, err := exec.Command("git", "-C", gapNoteRepoRoot(t), "grep", "-nF",
		"note := gapChangeNote(r)", "--", "cmd/spore/e2cmd.go").Output()
	if err != nil || !strings.Contains(string(uses), "gapChangeNote(r)") {
		t.Fatalf("the receive loop does not use gapChangeNote(): %v %q", err, string(uses))
	}

	// A private note literal must not survive. `git grep` exits 1 when there is
	// no match, which is the PASSING case here, so its error is not a failure.
	if out, _ := exec.Command("git", "-C", gapNoteRepoRoot(t), "grep", "-nF",
		"note := fmt.Sprintf(", "--", "cmd/spore/e2cmd.go").Output(); len(out) > 0 {
		t.Fatalf("a private format-based change-note survived in e2cmd.go: %s", out)
	}
}

func gapNoteRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	return root
}
