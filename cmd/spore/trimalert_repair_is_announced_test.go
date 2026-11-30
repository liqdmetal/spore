package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// ---------------------------------------------------------------------------
// P0-5 on the daemon side, the one event that changes what a user can recover
// and said nothing.
//
// trimAlertLine is the ONE place a daemon can speak about a trim pass, and its
// only test was `if !rep.Lost() { return "" }`. A pass that DESTROYED nothing
// was therefore silent -- including a pass that REWROTE a record's timestamp,
// which is the `Future` repair mailbox.Trim performs when a message is stamped
// ahead of this machine's clock (a record a TTL can never expire, so it is
// re-stamped to the trim time and retention applies from there).
//
// TrimReport.Repaired() exists for exactly that question and had ZERO
// production callers: it was asserted by one unit test and read by no daemon.
// MEASURED 2026-12-05 on the tree before this fix: `TrimReport{Future: 1}`
// returns Lost()=false, Repaired()=true, and trimAlertLine returned "" -- so
// the one pass that silently rewrites message timestamps was the one pass no
// daemon logged. A pass that both destroyed and repaired was loud, but only
// because of the loss.
//
// The distinction the fix preserves: a pass that lost nothing and repaired
// nothing must STAY silent (that is the counter-arm below, and it is the whole
// value of the original guard), while a repair without loss must speak.
// ---------------------------------------------------------------------------

// repairOnly is the shape that was invisible: one record re-stamped, nothing
// destroyed, nothing corrupt.
func repairOnly() mailbox.TrimReport {
	return mailbox.TrimReport{Kept: 1, Rotted: 0, Undated: 0, Corrupt: 0, Future: 1}
}

// TestTrimAlertLineSpeaksForARepairOnlyPass is the guard, stated as the
// operator's question: an operator reading the daemon log must be able to see
// that a timestamp was rewritten, because retention behaviour changed for that
// record as a result.
func TestTrimAlertLineSpeaksForARepairOnlyPass(t *testing.T) {
	rep := repairOnly()
	if rep.Lost() {
		t.Fatalf("fixture is wrong: a repair-only pass must not report a loss")
	}
	if !rep.Repaired() {
		t.Fatalf("fixture is wrong: Repaired() must be true for Future=1")
	}
	line := trimAlertLine("mailbox:", rep)
	if line == "" {
		t.Fatalf("a repair-only pass produced no log line, so a message whose "+
			"timestamp was REWRITTEN left no trace: rep=%+v", rep)
	}
	// The line must NAME the repair rather than merely being non-empty: a bare
	// "log trim kept 1" would announce a pass without saying what it changed,
	// which is the same silence with extra words.
	if !strings.Contains(line, "future") {
		t.Fatalf("the repair-only log line does not name the repair: %q", line)
	}
	if !strings.Contains(line, "re-stamped") {
		t.Fatalf("the repair-only log line does not say the stamp was rewritten: %q", line)
	}
	// And it must still state what survived, like every other trim line.
	if !strings.Contains(line, "kept 1") {
		t.Fatalf("the repair-only log line does not state what survived: %q", line)
	}
}

// TestTrimAlertLineStaysSilentWhenNothingHappened pins the counter-arm. Without
// it the fix above could be satisfied by logging every pass, which would make
// the daemon log useless in the ordinary case and would re-break the property
// the original guard existed for.
func TestTrimAlertLineStaysSilentWhenNothingHappened(t *testing.T) {
	for _, rep := range []mailbox.TrimReport{
		{},
		{Kept: 4},
		{Kept: 0},
	} {
		if line := trimAlertLine("mailbox:", rep); line != "" {
			t.Fatalf("a pass that neither lost nor repaired anything logged a "+
				"line: %q (rep=%+v)", line, rep)
		}
	}
}

// TestTrimAlertLineKeepsLossAndRepairDistinct guards the two events against
// being collapsed into one sentence. "3 messages were destroyed" and "1
// timestamp was rewritten" are different facts about a user's mail, and a
// single "something happened" line would describe neither.
func TestTrimAlertLineKeepsLossAndRepairDistinct(t *testing.T) {
	lostOnly := trimAlertLine("mailbox:", mailbox.TrimReport{Kept: 0, Rotted: 2})
	repairOnlyLine := trimAlertLine("mailbox:", repairOnly())
	if lostOnly == repairOnlyLine {
		t.Fatalf("a destroying pass and a repairing pass render the same line: %q",
			lostOnly)
	}
	// ASSERT THE STATED COUNT, NOT THE ABSENCE OF A WORD. This arm used to
	// require that "future" never appear in a destroying pass's line, which held
	// only while TrimReport.String omitted zero counts. It now states every count
	// including zeros (which its own doc comment always promised), so the word is
	// always present and its absence could no longer mean anything. "future 0" is
	// the sharper claim: it distinguishes "nothing was re-stamped" from "the
	// field was never rendered".
	//
	// IT READS THE RENDERING, NOT THE STRUCT FIELD, on purpose: the negative
	// control re-runs these arms against the pinned pre-fix source via -overlay
	// and fails when they do not compile there. String() exists on both trees,
	// and still fails by value on the old one, which never emitted "future 0".
	//
	// THE FIXTURE IS `lostOnly`, NOT `repairOnly()`. This arm first read
	// `if keep := repairOnly(); keep.Future == 0 && ...`, and repairOnly()
	// returns Future: 1 -- so the left operand was FALSE on every run, Go
	// short-circuited, and the guard could never fire. MEASURED: with the
	// renderer fix stashed, internal/mailbox failed and cmd/spore reported ok,
	// which is what a vacuous arm looks like from the outside. The field under
	// test is the DESTROYING pass's, because that is the render a reader sees
	// when nothing was repaired and needs to be able to tell zero from unrendered.
	if !strings.Contains(lostOnly, "future 0") {
		t.Fatalf("the destroying pass does not state future 0, so a repair cannot "+
			"be told from none: %q", lostOnly)
	}
	if strings.Contains(lostOnly, "future: ") {
		t.Fatalf("a pass that repaired nothing claims a repair: %q", lostOnly)
	}
}

// ---------------------------------------------------------------------------
// NEGATIVE CONTROL
//
// The guards above only mean something if the PRE-FIX code fails them. This
// control executes the pinned pre-fix module for real, via `go test -overlay`,
// rather than reasoning about it: the overlay swaps only trimalert.go, so this
// file stays in place and the same assertions run against the old decision
// function.
//
// It fails BY VALUE -- the pre-fix line comes back "" and the guard's own
// message is what fails -- never by absence (a compile error, a skip, or a
// missing symbol would all be "the control did not measure anything").
//
// The pin is a literal blob id, never `HEAD:path`: a pin loaded from HEAD
// becomes the fix the moment the fix is committed.
// ---------------------------------------------------------------------------

const prefixTrimalertBlob = "b56ea74b0801c576ee6d3e08623112423cd23435"

func TestControlThePrefixModuleIsSilentForARepairOnlyPass(t *testing.T) {
	if testing.Short() {
		t.Skip("control shells out to go test; skipped only under -short, " +
			"never as a pass")
	}
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	dir := t.TempDir()
	prefix := filepath.Join(dir, "trimalert.go")
	// `cat-file blob` and not `show <sha>:<path>`: this id already names a
	// blob, so a `:path` suffix would be a TREE lookup and fail "bad object".
	blob, err := exec.Command("git", "-C", repo, "cat-file", "blob",
		prefixTrimalertBlob).Output()
	if err != nil {
		t.Fatalf("the pinned pre-fix blob %s could not be read, so this control "+
			"measured NOTHING (this is a control failure, not a pass): %v",
			prefixTrimalertBlob, err)
	}
	// utf-8 explicitly: on Windows a bare read decodes with the locale codec and
	// this file's own prose carries non-ASCII characters.
	if err := os.WriteFile(prefix, blob, 0o600); err != nil {
		t.Fatalf("write prefix module: %v", err)
	}
	// The pinned text must still contain the collapse. If it does not, the pin
	// has drifted to a fixed blob and the control would pass for the wrong
	// reason.
	if !strings.Contains(string(blob), "if !rep.Lost() {") {
		t.Fatalf("the pinned blob does not carry the pre-fix decision " +
			"(`if !rep.Lost()`), so it cannot serve as a control")
	}

	// The overlay maps the ABSOLUTE path of the real file to the pre-fix copy,
	// so only that one file is replaced.
	target := filepath.Join(repo, "cmd", "spore", "trimalert.go")
	overlayPath := filepath.Join(dir, "overlay.json")
	overlay := map[string]map[string]string{
		"Replace": {target: prefix},
	}
	raw, err := json.Marshal(overlay)
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	if err := os.WriteFile(overlayPath, raw, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	// Only the value guard is selected, so this control cannot recurse into
	// itself (its own name does not match this -run pattern).
	cmd := exec.Command("go", "test", "./cmd/spore/",
		"-run", "^TestTrimAlertLineSpeaksForARepairOnlyPass$",
		"-count=1", "-overlay", overlayPath)
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	if runErr == nil {
		t.Fatalf("the PRE-FIX module PASSED the repair-only guard, so the guard "+
			"does not measure the defect:\n%s", text)
	}
	// The failure must be the guard's own assertion, by value. Anything else
	// (build failure, missing package) is a control that measured nothing and
	// must be reported as such rather than counted as a pass.
	if !strings.Contains(text, "timestamp was REWRITTEN left no trace") &&
		!strings.Contains(text, "produced no log line") {
		t.Fatalf("the pre-fix run failed for some other reason, so this control "+
			"did not measure the defect:\n%s", text)
	}
	fmt.Printf("control OK: pre-fix module fails the repair-only guard by "+
		"value (blob %s)\n", prefixTrimalertBlob)
}
