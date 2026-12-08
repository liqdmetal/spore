package main

// A RECORD THIS BUILD CANNOT HAVE WRITTEN REPORTED 999 PHANTOM REFUSALS.
//
// THE MEASUREMENT, BEFORE ANY CODE CHANGED
// ----------------------------------------
// `refusals.json` is written only from in-memory counts, so in normal operation
// every key is one of the seven `whisper.RefusalCause` constants. `loadRefusals`
// validated nothing, and `reportRefusals` summed whatever it found:
//
//	causes := make([]string, 0, len(counts))
//	for c := range counts { causes = append(causes, string(c)) }
//	for _, c := range causes {
//		total += counts[whisper.RefusalCause(c)]
//		...
//	}
//	fmt.Printf("%d payload(s) were dropped and never reached this inbox: %s\n",
//		total, ...)
//
// Driving the SHIPPING binary over a mailbox dir whose refusals.json held
// {"sender_not_pinned": 2, "totally_invented_cause": 999} printed:
//
//	1001 payload(s) were dropped and never reached this inbox:
//	    sender_not_pinned=2 totally_invented_cause=999
//	(a refusal is enforcement, not an outage: sender_not_pinned means ...)
//
// TWO payloads were refused. The total is the figure an operator acts on, and it
// stated 1001 under a cause no code path in this build can produce. The trailer
// then explained exactly one of the two names, so the 999 sat on screen
// unaccounted for.
//
// WHY THIS IS THE REPO'S OWN DEFECT CLASS
// ---------------------------------------
// A count is a claim about the world. Summing a key the build cannot interpret
// into the total publishes a measurement nothing supports -- ABSENT-vs-ZERO one
// level up: not "no refusals" but "refusals under a cause that does not exist".
// The remedies differ: 999 real refusals means audit the mailbox against the
// build that wrote them, while an unrecognised key means this binary cannot say
// what it means.
//
// WHAT THE FIX DOES, AND WHAT IT DELIBERATELY DOES NOT
// ----------------------------------------------------
// Unknown keys are still RENDERED with their count, and explicitly excluded from
// the total. Dropping them would be the opposite failure -- a record written by
// another build holds REAL refusals, and hiding them loses mail the operator
// needs to know about. So the surface states both figures and names which one it
// can stand behind.
//
// WHY EVERY ARM HERE COMPILES ON BOTH TREES
// -----------------------------------------
// Each arm calls the shipping `mailboxList` and reads only stdout. No arm names
// `whisper.IsKnownRefusalCause` or any other symbol the fix adds, so the overlay
// control fails BY VALUE (a false total in the output) rather than by build
// error -- the fail-by-absence shape this repo has recorded three times.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// refusalRecordDir mints a mailbox whose durable record is exactly `counts`.
func refusalRecordDir(t *testing.T, counts string) string {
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

// listOver runs the real command and returns everything it printed.
func listOver(t *testing.T, dir string) string {
	t.Helper()
	return capturePrinted(t, func() { mailboxList([]string{"-dir", dir}) })
}

// ---------------------------------------------------------------------------
// PREMISE: the fixture really is the shape claimed.
// ---------------------------------------------------------------------------
func TestPremiseTheInventedCauseReachesTheSurface(t *testing.T) {
	dir := refusalRecordDir(t,
		`{"sender_not_pinned": 2, "totally_invented_cause": 999}`)
	out := listOver(t, dir)
	if !strings.Contains(out, "totally_invented_cause") {
		t.Fatalf("the invented key never reached the surface, so the arms below "+
			"measure nothing:\n%s", out)
	}
	if !strings.Contains(out, "sender_not_pinned=2") {
		t.Fatalf("the real refusal is missing from the fixture's output:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// THE GUARDS. Each FAILS on the pre-fix tree by value.
// ---------------------------------------------------------------------------
func TestTheTotalExcludesACauseThisBuildDoesNotDefine(t *testing.T) {
	dir := refusalRecordDir(t,
		`{"sender_not_pinned": 2, "totally_invented_cause": 999}`)
	out := listOver(t, dir)

	if strings.Contains(out, "1001 payload(s)") {
		t.Fatalf("999 unattributable refusals were summed into the total the "+
			"operator acts on:\n%s", out)
	}
	if !strings.Contains(out, "2 payload(s) were dropped") {
		t.Fatalf("the two real refusals are no longer stated as the total:\n%s", out)
	}
}

func TestTheUnrecognisedCountIsStillNamedAndNotHidden(t *testing.T) {
	dir := refusalRecordDir(t,
		`{"sender_not_pinned": 2, "totally_invented_cause": 999}`)
	out := listOver(t, dir)

	// It must survive: a record from another build holds real refusals.
	if !strings.Contains(out, "totally_invented_cause=999") {
		t.Fatalf("an unrecognised cause was DELETED from the output, which loses "+
			"real refusals rather than refusing to total them:\n%s", out)
	}
	if !strings.Contains(out, "NOT included") {
		t.Fatalf("the unrecognised count was not labelled as excluded from the "+
			"total, so a reader cannot tell which figure to trust:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// CONTROLS. Each passes on BOTH trees, so a red control is never a guard.
// ---------------------------------------------------------------------------
func TestControlAKnownCauseAloneIsUnaffected(t *testing.T) {
	dir := refusalRecordDir(t, `{"sender_not_pinned": 3}`)
	out := listOver(t, dir)

	if !strings.Contains(out, "3 payload(s) were dropped") {
		t.Fatalf("a normal record no longer states its total:\n%s", out)
	}
	if !strings.Contains(out, "sender_not_pinned=3") {
		t.Fatalf("a normal record no longer names its cause:\n%s", out)
	}
	if strings.Contains(out, "NOT included") {
		t.Fatalf("a fully recognised record printed the unrecognised-cause line:\n%s", out)
	}
	// THE SUBJECT IS "A REMEDY TRAILER IS STILL PRINTED", NOT THE WORDING OF ONE
	// SENTENCE. This control passed on both trees until the trailer was changed to
	// name only the causes a record actually holds; it then failed on the FIXED
	// tree because it pinned the pre-fix sentence verbatim ("not to ignore the
	// payload"), which is exactly the sentence the fix removed.
	//
	// A control that pins a string a legitimate change rewrites is not measuring
	// its stated property -- it is measuring the wording. What this control
	// exists to catch is the trailer being DELETED for an ordinary record, so it
	// asserts the part that is true on both trees: the general enforcement
	// sentence, plus a remedy for the one cause present.
	if !strings.Contains(out, "a refusal is enforcement") {
		t.Fatalf("the remedy trailer was lost for a normal record:\n%s", out)
	}
	if !strings.Contains(out, "pin it if you trust it") {
		t.Fatalf("the present cause lost its remedy sentence:\n%s", out)
	}
}

func TestControlSeveralKnownCausesStillSum(t *testing.T) {
	dir := refusalRecordDir(t, `{"sender_not_pinned": 3, "undecryptable": 4}`)
	out := listOver(t, dir)

	if !strings.Contains(out, "7 payload(s) were dropped") {
		t.Fatalf("the sum of known causes is wrong:\n%s", out)
	}
	if strings.Contains(out, "NOT included") {
		t.Fatalf("known-only record printed the unrecognised-cause line:\n%s", out)
	}
}

func TestControlAnEmptyRecordSaysNothing(t *testing.T) {
	dir := refusalRecordDir(t, `{}`)
	out := listOver(t, dir)

	if strings.Contains(out, "payload(s) were dropped") {
		t.Fatalf("an empty record claimed refusals:\n%s", out)
	}
}

func TestControlAnUnknownCauseOnlyRecordStillNamesItsFigure(t *testing.T) {
	// A CONTROL by measurement, not intent: the pre-fix tree also prints
	// "7 payload(s)" here, so this arm passes on both. Its subject is that the
	// only figure in the record survives at all -- a fix that deleted unknown
	// keys to make the total honest would pass every guard and fail this.
	dir := refusalRecordDir(t, `{"another_builds_cause": 7}`)
	out := listOver(t, dir)

	if strings.Contains(out, "0 payload(s) were dropped") {
		t.Fatalf("a record holding seven unattributable refusals read as zero:\n%s", out)
	}
	if !strings.Contains(out, "another_builds_cause=7") {
		t.Fatalf("the only figure in the record was dropped:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// NEGATIVE CONTROL, by value: the GUARD arm must fail on the pinned pre-fix
// sources, and fail for the right reason.
// ---------------------------------------------------------------------------

// The guard this control drives, under the overlay.
const refusalTotalGuardName = "TestTheTotalExcludesACauseThisBuildDoesNotDefine"

// preFixOverlayRun applies `blobs` through `go test -overlay` and runs THE GUARD
// arm against the pinned source.
//
// IT DOES NOT REUSE the package's shared `overlayRun`. That helper hardcodes
// `-run ^TestAnUnaccountedForLossIsNotReportedAsAccountedFor$`, so calling it
// here would select a different test: go reports "no tests to run", exits 0, and
// this control would read as a pass over an assertion that never executed. A
// control that cannot run its own subject is not a control.
//
// IT ALSO DOES NOT SELECT THIS CONTROL ARM. Driving the control under the overlay
// would re-enter this function against the same tree and recurse; what must be
// measured is whether the GUARD fails when the defect is present.
func preFixOverlayRun(t *testing.T, blobs map[string]string) (string, bool) {
	t.Helper()
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}

	work := t.TempDir()
	replace := map[string]string{}
	for relPath, sha := range blobs {
		out, err := exec.Command("git", "-C", root, "cat-file", "blob", sha).Output()
		if err != nil {
			t.Fatalf("cannot read pinned pre-fix blob %s (%s): %v", sha, relPath, err)
		}
		dest := filepath.Join(work, strings.ReplaceAll(relPath, "/", "_"))
		if err := os.WriteFile(dest, out, 0o600); err != nil {
			t.Fatalf("write pinned %s: %v", relPath, err)
		}
		replace[filepath.Join(root, filepath.FromSlash(relPath))] = dest
	}

	// A test file written AFTER these controls can name a symbol the fix ADDS,
	// and then the pinned tree fails at COMPILE time instead of measuring -- the
	// control reports "the fix is not load-bearing" while having read nothing.
	// MEASURED 2026-12-22: adding the stated-empty pins-file guard failed this
	// control with nine "undefined:" lines, every one of them a symbol that
	// guard's fix introduces. The sibling helper in
	// mailbox_get_absence_is_not_proof_test.go already stubs from
	// stubOnlyForOverlay; this one did not, so the two controls disagreed about
	// which files can exist on a pinned tree and only one of them could measure.
	for _, relPath := range stubOnlyForOverlay {
		stub := filepath.Join(work, strings.ReplaceAll(relPath, "/", "_")+"_stub")
		if err := os.WriteFile(stub, []byte("package main\n"), 0o600); err != nil {
			t.Fatalf("write overlay stub %s: %v", relPath, err)
		}
		replace[filepath.Join(root, filepath.FromSlash(relPath))] = stub
	}

	blob, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./cmd/spore/", "-count=1",
		"-run", "^"+refusalTotalGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, _ := cmd.CombinedOutput()
	out := string(combined)
	// A ZERO-TEST RUN IS NOT A FAILURE EITHER. "no tests to run" would make the
	// guard look red while measuring nothing, which is the same lie in the other
	// direction.
	if strings.Contains(out, "no tests to run") {
		t.Fatalf("the overlay selector matched no test, so this control measured "+
			"nothing:\n%s", out)
	}
	if strings.Contains(out, "undefined:") || strings.Contains(out, "build failed") {
		t.Fatalf("the overlay tree did not COMPILE, so the control measured "+
			"nothing. A control that dies of a build error is not a control:\n%s", out)
	}
	return out, strings.Contains(out, "--- FAIL: "+refusalTotalGuardName)
}

func TestControlThePreFixSurfaceSumsAnUnknownCause(t *testing.T) {
	out, guardFailed := preFixOverlayRun(t, map[string]string{
		"internal/whisper/refusal.go": "ca00ce212b42d7c3d67f92d15bb2657c222c8fa5",
		"cmd/spore/mailboxcmd.go":     "41f7d79dfcc85f665d36b81ac3cce45fba6789bc",
	})

	if !guardFailed {
		t.Fatalf("the guard PASSED against the pinned pre-fix sources, so the fix "+
			"is not load-bearing and this control measures nothing:\n%s", out)
	}
	// And the failure must be BY VALUE: the phantom total is what broke it.
	if !strings.Contains(out, "1001 payload(s)") {
		t.Fatalf("the guard failed for a reason other than the phantom total, so "+
			"the control is aimed at the wrong defect:\n%s", out)
	}
}
