package main

// A report that could not persist its losses, or that holds unswept expired
// keys, was rendered as "every message accounted for".
//
// THE MEASUREMENT, BEFORE ANY CODE CHANGED (f5f231c)
// --------------------------------------------------
// `GapReport` carries FIVE loss facts. `Empty()` read three of them:
//
//      func (r GapReport) Empty() bool {
//              return len(r.Pending) == 0 && len(r.Lost) == 0 && r.LostTotal == 0
//      }
//
// and the receive loop uses `Empty()` as the gate for its all-clear line
// (cmd/spore/e2cmd.go, reportGaps):
//
//      if r.Empty() {
//              ... fmt.Fprintln(os.Stderr, "e2 gaps: none — every message
//                                      accounted for")
//              return
//      }
//
// Driving the real functions over all five fields:
//
//      report                            Empty()   what the loop prints
//      clean                             true      (silently nothing)   OK
//      Pending 1                         false     "1 recoverable"      OK
//      LostTotal 3                       false     "3 confirmed lost"   OK
//      ExpiredUnclassified 7             TRUE      "every message accounted for"
//      LossPersistenceError "disk full"  TRUE      "every message accounted for"
//      both                              TRUE      "every message accounted for"
//
// WHY THE TWO IGNORED FIELDS ARE THE WORST ONES TO IGNORE
// ------------------------------------------------------
// `LossPersistenceError` means confirmed loss could NOT be written to the loss
// ledger. `LostTotal` is read back FROM that ledger, so the moment persistence
// fails the published count is a LOWER BOUND — and the code printed it as an
// accounted-for conversation. `ExpiredUnclassified` counts persisted keys whose
// deadline passed while nothing swept them: whether each is recoverable is
// UNKNOWN, and unknown was printed as zero. Both are this repo's ABSENT-vs-ZERO
// failure, and worse than silence because the sentence is stated as good news.
//
// THE FIX, in two layers
// ----------------------
//   1. `Empty()` reads all five fields, so a report with a persistence failure
//      or unswept expiries is no longer "nothing to say".
//   2. `gapReportLines()` names both conditions, and emits its
//      "N recoverable, M confirmed lost" header only when there is a pending or
//      lost count to report — otherwise that header would read "0 message(s)
//      still recoverable, 0 confirmed lost" directly above a line saying
//      confirmed loss went unpersisted.
// The change-note in the receive loop widened from "pending/lost" to
// "pending/lost/expired/persist-error" so a newly-failed ledger re-announces
// instead of deduping away as the old "0/0".
//
// WHY THIS FILE COMPILES ON BOTH TREES
// ------------------------------------
// Every arm reads only `ratchetwire.GapReport`, `.Empty()` and
// `gapReportLines()` — all of which exist BOTH before and after the fix. No arm
// names a symbol the fix introduced, so the control fails by VALUE on the pinned
// tree rather than dying at build time (a fail-by-absence, which measures
// nothing).
//
// The negative controls apply pinned pre-fix source through `go test -overlay`,
// so the repository is never written to.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

const (
	// preFixGapReportSHA is cmd/spore/gapreport.go before this fix. A BLOB id,
	// so it is read with `git cat-file blob` — `git show <blob>:<path>` is a
	// TREE lookup and dies "bad object".
	preFixGapReportSHA = "5188ee8539912cbaebbe8aa94ba42beede2effd2"
	// preFixLossSHA is internal/ratchetwire/loss.go before this fix.
	preFixLossSHA = "3a8924a9a8d4d3a65a8aeb28dce7bc6a9974c9c3"
	// preFixStatusSHA is cmd/spore/status.go before the message-gaps fix.
	// It must be pinned ALONGSIDE gapreport.go: the fix routes the status
	// branch through messageGapsCheck, so overlaying only the renderer
	// leaves that call undefined and the control dies at COMPILE time
	// instead of measuring the defect.
	//
	// RE-POINTED 2026-12-22, and the old value is the reason. It used to be
	// 3cf7a898 (status.go at 348116a, tag v0.9.0), which predates the LoRa
	// endpoint-redaction work by two commits. A LATER test file,
	// doctorlora_test.go:205, calls redactProbeDetail(), which 3bef3d5 ADDS to
	// status.go -- so overlaying the pre-fix status.go left that symbol
	// undefined and this control died of `undefined: redactProbeDetail`.
	//
	// MEASURED 2026-12-22 at a789ca7 in a detached worktree: the arm failed
	// with "the control failed to COMPILE ... undefined: redactProbeDetail",
	// which is a control that measured NOTHING while reading as "the fix is
	// not load-bearing". The same failure pre-dated the store change in this
	// branch, so it is not a consequence of it.
	//
	// 70136c4e is status.go at 3bef3d5: it HAS redactProbeDetail (4 refs) and
	// has NO messageGapsCheck (0 refs), which is exactly the contemporaneous
	// pre-fix shape. Verified by driving the overlay with it before this
	// landed: rc=1 on "0 message(s) still recoverable, 0 confirmed lost",
	// i.e. the zero-header assertion, not a build error.
	preFixStatusSHA = "70136c4e8d59ee0a788e22da2f2a78cfd02987d9"

	// preFixEmptySentinel is the three-field return, present only BEFORE.
	preFixEmptySentinel = "return len(r.Pending) == 0 && len(r.Lost) == 0 && r.LostTotal == 0"
	// postFixEmptySentinel is present only AFTER.
	postFixEmptySentinel = "r.ExpiredUnclassified == 0 && r.LossPersistenceError == \"\""

	// unaccountedGuardName is the guard subprocess the controls re-run under
	// overlay. It is the arm that must FAIL on the pre-fix tree.
	unaccountedGuardName = "TestAnUnaccountedForLossIsNotReportedAsAccountedFor"
)

// expiryReport is the shape the persistence-failure and unswept cases take.
func expiryReport() ratchetwire.GapReport {
	return ratchetwire.GapReport{ExpiredUnclassified: 7}
}

func persistenceReport() ratchetwire.GapReport {
	return ratchetwire.GapReport{LossPersistenceError: "write failed: disk full"}
}

// TestAnUnaccountedForLossIsNotReportedAsAccountedFor is THE GUARD. It runs on
// the fixed tree, and under overlay on the pinned pre-fix tree where it must
// fail on its own assertion.
func TestAnUnaccountedForLossIsNotReportedAsAccountedFor(t *testing.T) {
	cases := []struct {
		name   string
		report ratchetwire.GapReport
		want   string
	}{
		{"unswept expired keys", expiryReport(), "7 expired key(s) not yet classified"},
		{"unpersisted loss", persistenceReport(), "could not be persisted"},
		{
			"both at once",
			ratchetwire.GapReport{ExpiredUnclassified: 4,
				LossPersistenceError: "state dir readonly"},
			"could not be persisted",
		},
	}

	for _, c := range cases {
		// THE GUARD, by value: neither condition may read as "nothing to say".
		if c.report.Empty() {
			t.Fatalf("%s: Empty() answered true, so the receive loop prints "+
				"\"every message accounted for\" over %+v", c.name, c.report)
		}
		lines := gapReportLines(c.report)
		if len(lines) == 0 {
			t.Fatalf("%s: report produced no lines, so an operator learns "+
				"nothing: %+v", c.name, c.report)
		}
		joined := strings.Join(lines, "\n")
		if !strings.Contains(joined, c.want) {
			t.Fatalf("%s: the rendered report does not name the condition "+
				"(want %q); got %q", c.name, c.want, joined)
		}
		// The header counts pending and confirmed-lost MESSAGES. Printing it
		// with both at zero puts "0 message(s) still recoverable, 0 confirmed
		// lost" directly above a line saying loss exists.
		if strings.Contains(joined, "0 message(s) still recoverable, 0 confirmed lost") {
			t.Fatalf("%s: the message-count header was printed with nothing to "+
				"count, above a line reporting real loss: %q", c.name, joined)
		}
	}
}

// TestACleanReportIsStillSilent is a COUNTER-ARM: it must pass on BOTH trees.
// A conversation with nothing missing must produce no output at all, or every
// normal run becomes noise and the report stops being read.
func TestACleanReportIsStillSilent(t *testing.T) {
	r := ratchetwire.GapReport{}
	if !r.Empty() {
		t.Fatalf("a clean report is not Empty(): %+v", r)
	}
	if lines := gapReportLines(r); lines != nil {
		t.Fatalf("a clean report produced lines: %#v", lines)
	}
}

// TestPendingAndLostStillPrintTheirCounts is a COUNTER-ARM: the header must not
// be lost while the two absent-only conditions gain lines.
func TestPendingAndLostStillPrintTheirCounts(t *testing.T) {
	deadline := time.Date(2030, 6, 1, 12, 0, 0, 0, time.UTC)
	r := ratchetwire.GapReport{
		Pending:   []ratchetwire.MessageGap{{N: 3, Deadline: deadline}},
		Lost:      []ratchetwire.MessageGap{{N: 1, Deadline: deadline}},
		LostTotal: 5,
	}
	lines := gapReportLines(r)
	if len(lines) == 0 {
		t.Fatal("a lossy report produced no lines")
	}
	if !strings.Contains(lines[0], "1 message(s) still recoverable") ||
		!strings.Contains(lines[0], "5 confirmed lost") {
		t.Fatalf("the count header lost a figure: %q", lines[0])
	}
}

// TestLostOnlyStillReports is a COUNTER-ARM from this repo's own history: a
// lost-only report must never be silent, because that hides permanent data loss.
func TestLostOnlyStillReports(t *testing.T) {
	r := ratchetwire.GapReport{LostTotal: 1, Lost: []ratchetwire.MessageGap{{N: 7}}}
	if r.Empty() {
		t.Fatal("a lost-only report is Empty()")
	}
	lines := gapReportLines(r)
	if len(lines) == 0 {
		t.Fatal("a lost-only report was silent")
	}
	if !strings.Contains(lines[0], "1 confirmed lost") {
		t.Fatalf("unexpected header: %q", lines[0])
	}
}

// ---------------------------------------------------------------------------
// The negative controls: pinned pre-fix source through `go test -overlay`.
// ---------------------------------------------------------------------------

// stubOnlyForOverlay lists test files that name symbols the fix ADDS. The
// overlay controls replace each with an empty package before compiling against
// a pinned pre-fix blob, so the pin fails BY VALUE rather than by build error.
var stubOnlyForOverlay = []string{
	"cmd/spore/message_gaps_status_names_every_condition_test.go",
	// Added with the capped-loss guard. The pinned blob 5188ee85 predates
	// messageGapsCheck entirely, so any arm naming it fails to COMPILE there and
	// the control would report "the fix is not load-bearing" while measuring
	// nothing. MEASURED 2026-12-09: the first full-suite run after adding that
	// guard failed here with "undefined: messageGapsCheck" at six sites.
	"cmd/spore/message_gaps_status_names_a_capped_loss_test.go",
	// Added with the gap-change-note guard. These arms call gapChangeNote(),
	// which the fix ADDS, so against the pinned pre-fix e2cmd.go they would
	// fail to COMPILE and the control would report "the fix is not
	// load-bearing" while measuring nothing — the failure this list has
	// already recorded twice.
	"cmd/spore/gap_change_note_names_a_saturated_ledger_test.go",
	// Added with the persistence-routing guard. It calls addMessageGapsCheck(),
	// which the fix ADDS to status.go, so the pinned pre-fix status.go would
	// leave it undefined and both overlay controls would measure a build
	// failure instead of the defect.
	"cmd/spore/message_gaps_status_routes_a_persistence_error_test.go",
	// Added with the stated-empty pins-file guard. These arms name
	// pinsFromFileWithState, pinFileStatedEmpty, pinFileAbsent and
	// pinSources.withFileState, all of which the fix ADDS, so against the pinned
	// pre-fix mailboxcmd.go they fail to COMPILE and both overlay controls would
	// report "the fix is not load-bearing" while measuring nothing. MEASURED
	// 2026-12-22: the full-suite run after adding that guard failed here twice
	// with "undefined: pinsFromFileWithState" at six sites and "type pinSources
	// has no field or method withFileState".
	"cmd/spore/stated_empty_pin_file_is_not_an_absent_one_test.go",
}

// overlayRun writes the given pinned blobs into a temp tree and re-runs the
// guard subprocess against them. Returns the combined output and whether it
// passed.
func overlayRun(t *testing.T, blobs map[string]string) (string, bool) {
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
		replacement := filepath.Join(work, strings.ReplaceAll(relPath, "/", "_"))
		if err := os.WriteFile(replacement, out, 0o600); err != nil {
			t.Fatalf("write pinned %s: %v", relPath, err)
		}
		replace[filepath.Join(root, filepath.FromSlash(relPath))] = replacement
	}

	// A TEST FILE ADDED AFTER THESE CONTROLS WERE WRITTEN CAN NAME A SYMBOL THE
	// FIX ADDS, and then the pinned tree fails at COMPILE time instead of
	// measuring -- the control proves nothing while reading as "the fix is not
	// load-bearing". MEASURED 2026-12-07: `messageGapsCheck` is new in the fix,
	// so a sibling guard naming it made BOTH controls below report
	// "undefined: messageGapsCheck" against the pin.
	//
	// Neutralised here, in the one place both controls share, rather than in
	// each call site: a stub replaces the file with an empty package so the
	// pinned sources compile and the guard really runs. Any future guard file
	// that names a post-fix symbol gets added to this list in the same commit,
	// which is the rule this file's own note already records.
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
		"-run", "^"+unaccountedGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	return string(combined), runErr == nil
}

// TestThePreFixEmptyIgnoresTheTwoAbsentFields drives the pinned pre-fix
// loss.go and requires the guard to fail BY VALUE on it.
func TestThePreFixEmptyIgnoresTheTwoAbsentFields(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", preFixLossSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixLossSHA, err)
	}
	source := string(out)
	if !strings.Contains(source, preFixEmptySentinel) {
		t.Fatalf("the pinned blob lacks the pre-fix three-field return; the pin "+
			"is aimed at the wrong artifact. blob=%s", preFixLossSHA)
	}
	if strings.Contains(source, postFixEmptySentinel) {
		t.Fatalf("the pinned blob already contains the fix, so it cannot be a "+
			"negative control. blob=%s", preFixLossSHA)
	}

	text, passed := overlayRun(t, map[string]string{
		"internal/ratchetwire/loss.go": preFixLossSHA,
	})
	if passed {
		t.Fatalf("the control PASSED on the pre-fix Empty(), so the guard is "+
			"vacuous — it does not distinguish the defect from the fix. "+
			"Control output:\n%s", text)
	}
	if strings.Contains(text, "build failed") ||
		strings.Contains(text, "undefined:") ||
		strings.Contains(text, "cannot use") {
		t.Fatalf("the control failed to COMPILE against the pre-fix tree, so it "+
			"measured nothing. Control output:\n%s", text)
	}
	if !strings.Contains(text, "Empty() answered true") {
		t.Fatalf("the pre-fix run failed, but not on the Empty() assertion, so "+
			"it is measuring something else. Control output:\n%s", text)
	}
}

// TestThePreFixRenderPrintsAZeroHeaderOverRealLoss drives the pinned pre-fix
// gapreport.go with the FIXED Empty(), which isolates the RENDERING layer: the
// gate now lets the report through, and the old renderer answers with
// "0 message(s) still recoverable, 0 confirmed lost" and nothing else.
func TestThePreFixRenderPrintsAZeroHeaderOverRealLoss(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", preFixGapReportSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixGapReportSHA, err)
	}
	source := string(out)
	if strings.Contains(source, "could not be persisted") {
		t.Fatalf("the pinned blob already names the persistence failure, so it "+
			"cannot be a negative control. blob=%s", preFixGapReportSHA)
	}

	// A PIN CAN BE CORRECT FOR ITS OWN FILE AND STILL NOT COMPILE, because the
	// overlay compiles the WHOLE package: any symbol another test file needs
	// from status.go must exist in the pinned blob too. MEASURED 2026-12-22:
	// the previous pin predated redactProbeDetail, so this control died of
	// `undefined: redactProbeDetail` and reported a build failure as a
	// measurement. Asserted here BY VALUE so a future re-point fails with a
	// named reason instead of a compiler message.
	statusSrc, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixStatusSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix status blob %s: %v", preFixStatusSHA, err)
	}
	for _, sym := range []string{"redactProbeDetail"} {
		if !strings.Contains(string(statusSrc), sym) {
			t.Fatalf("the pinned pre-fix status.go lacks %s, which another test file in "+
				"this package calls, so the overlay cannot compile and this control "+
				"would measure a build error instead of the defect. blob=%s",
				sym, preFixStatusSHA)
		}
	}

	text, passed := overlayRun(t, map[string]string{
		"cmd/spore/gapreport.go": preFixGapReportSHA,
		"cmd/spore/status.go":    preFixStatusSHA,
	})
	if passed {
		t.Fatalf("the control PASSED against the pre-fix renderer, so this "+
			"guard is vacuous. Control output:\n%s", text)
	}
	if strings.Contains(text, "build failed") ||
		strings.Contains(text, "undefined:") ||
		strings.Contains(text, "cannot use") {
		t.Fatalf("the control failed to COMPILE against the pre-fix renderer, so "+
			"it measured nothing. Control output:\n%s", text)
	}
	// The pre-fix renderer's failure is the zero header, not the missing name.
	if !strings.Contains(text, "0 message(s) still recoverable, 0 confirmed lost") &&
		!strings.Contains(text, "does not name the condition") {
		t.Fatalf("the pre-fix run failed, but not on the header or naming "+
			"assertion. Control output:\n%s", text)
	}
}
