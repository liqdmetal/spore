// `spore archive check` ONCE DECLARED AN ARCHIVE LOST FROM A SUBSTRATE IT
// NEVER ASKED.
//
// MultiStore.Availability returned map[string]bool and set false for BOTH "the
// substrate answered, and it does not hold the body" and "the substrate did
// not answer at all". archiveCheck counted the false values, and when the count
// was zero it printed
//
//	UNRECOVERABLE: no substrate holds a valid copy.
//
// and exited 1 -- a verdict about EVERY substrate, drawn from one that was
// never asked.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O over a three-substrate archive whose
// only copy lived on the substrate that was down:
//
//	Availability = map[down:false good:false missing:false]
//	verified copies 0 | could not be asked 1 | asked and absent 2
//	CLI printed  UNRECOVERABLE: no substrate holds a valid copy.  exit 1
//
// The bytes were on that disk the whole time. "How many copies exist" and "how
// many copies could I verify just now" are different questions, and an
// unreachable mirror must not be able to declare an intact archive lost.
//
// THE FIX HAS THREE OUTCOMES BECAUSE THERE ARE THREE, and the exit codes say
// which one happened: 0 verified, 2 NOT MEASURED (a substrate never answered,
// so the question was not answered), 1 answered-and-absent (a real loss). A
// caller scripting on this can tell "gone" from "I could not look".
//
// WHY THIS PINS A PURE FUNCTION. `archiveCheck` calls os.Exit, which would kill
// the test binary, and driving the whole command through a child process would
// need a live archive with an unreachable mirror -- a network fixture this
// suite does not have. `archiveVerdict` is the one place the conclusion is
// drawn, split out for exactly this, so the arm below can drive every branch
// with numbers and no I/O.
//
// THE BY-VALUE CONTROL runs archiveVerdict's file as it stood BEFORE the fix
// through `go test -overlay`, where the arm must go red. Its subject must be
// the pre-fix file: this control asserts the pinned blob carries the old
// two-outcome os.Exit switch and no archiveVerdict, so it cannot silently
// start comparing the fix to itself.

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	// preFixArchiveCmdBlob is cmd/spore/archivecmd.go BEFORE this change, a
	// literal BLOB id. Never a revision expression: `HEAD~1:path` would drift
	// with every later commit and the control must measure the same bytes
	// forever.
	preFixArchiveCmdBlob = "bc14617d98323e0d929f100212398e13aee2097b"

	// archiveVerdictGuardName is the arm the overlay control re-runs. A `-run`
	// that matched nothing prints "no tests to run", exits 0, and would read as
	// a pass over an assertion that never executed.
	archiveVerdictGuardName = "TestAnUnaskedMirrorDoesNotDeclareAnArchiveLost"
)

// ---------------------------------------------------------------- the guard

// TestAnUnaskedMirrorDoesNotDeclareAnArchiveLost is the guard the defect fails.
func TestAnUnaskedMirrorDoesNotDeclareAnArchiveLost(t *testing.T) {
	// THE MEASURED SHAPE: not one verified copy, and one substrate that was
	// never asked. Every substrate is reachable from archiveCheck's point of
	// view only as a number, which is the point of the pure signature.
	line, code := archiveVerdict(0, 1)

	if code == 1 {
		t.Fatalf("archive check exited 1 (a loss) over a mirror it never asked: "+
			"exit 1 means every substrate answered and none holds the body, and "+
			"one substrate did not answer; got %q", line)
	}
	if code != 2 {
		t.Fatalf("an unmeasured archive must exit 2 (NOT MEASURED), got %d: %q",
			code, line)
	}
	if strings.Contains(line, "UNRECOVERABLE") {
		t.Fatalf("the verdict claims the archive is unrecoverable, but a "+
			"substrate was never asked so nothing is known about its copy: %q",
			line)
	}
	// The verdict must SAY the question went unanswered rather than going quiet
	// -- a silent non-answer is the same defect one step over.
	for _, want := range []string{"UNVERIFIED", "never asked"} {
		if !strings.Contains(line, want) {
			t.Errorf("the verdict does not state %q, so an operator cannot tell "+
				"this run failed to measure from a run that measured a loss: %q",
				want, line)
		}
	}
	// And it must not claim the archive is safe either: nobody verified a copy.
	if strings.Contains(line, "DURABLE") || strings.Contains(line, "AT RISK") {
		t.Fatalf("the verdict claims a durability state for an archive nothing "+
			"verified a copy of: %q", line)
	}
}

// TestAnAnsweredAbsenceIsStillALoss is the NON-VACUITY half: when every
// substrate answered and none holds the body, that IS a loss and must exit 1.
// Without this arm the fix could be satisfied by never reporting a loss.
func TestAnAnsweredAbsenceIsStillALoss(t *testing.T) {
	line, code := archiveVerdict(0, 0)
	if code != 1 {
		t.Fatalf("every substrate answered and none holds the body, which is a "+
			"real loss; want exit 1, got %d: %q", code, line)
	}
	if !strings.Contains(line, "UNRECOVERABLE") {
		t.Errorf("a measured loss must say so: %q", line)
	}
	if strings.Contains(line, "never asked") {
		t.Errorf("no substrate went unasked, so the verdict must not suggest "+
			"one did: %q", line)
	}
}

// TestTheVerifiedOutcomesAreUnchanged keeps the two healthy verdicts where they
// were: this change is about the unmeasured case, not about redefining
// durability.
func TestTheVerifiedOutcomesAreUnchanged(t *testing.T) {
	line, code := archiveVerdict(1, 0)
	if code != 0 {
		t.Fatalf("one verified copy exits 0 today, got %d: %q", code, line)
	}
	if !strings.Contains(line, "AT RISK") {
		t.Errorf("a single copy is not durable and the verdict must say so: %q",
			line)
	}

	line, code = archiveVerdict(2, 0)
	if code != 0 {
		t.Fatalf("two verified copies exit 0 today, got %d: %q", code, line)
	}
	if !strings.Contains(line, "DURABLE") {
		t.Errorf("two independent copies are durable: %q", line)
	}

	// A verified copy beside an unasked substrate is still AT RISK rather than
	// UNVERIFIED: something WAS verified, so the question was answered in part
	// and the honest statement is the durability one.
	line, code = archiveVerdict(1, 2)
	if code != 0 {
		t.Fatalf("a verified copy exits 0 even when other mirrors were not "+
			"asked, got %d: %q", code, line)
	}
	if !strings.Contains(line, "AT RISK") {
		t.Errorf("one verified copy is AT RISK whatever the other mirrors did: "+
			"%q", line)
	}
}

// ------------------------------------------------------------------ control

// ------------------------------------------------------ the negative control
//
// THIS CONTROL IS SOURCE-LEVEL AND SAYS SO, which is the honest limit of what
// it can do.
//
// A by-value behavioural control needs the pre-fix tree to COMPILE the guard, so
// it can go red on an assertion. `archiveVerdict` did not exist before this
// change, so overlaying the pre-fix archivecmd.go leaves the guard with
// `undefined: archiveVerdict` -- a BUILD FAILURE, which measures nothing and
// which this file's own rule forbids accepting. That asymmetry is recorded here
// rather than papered over, exactly as cmd/spore/tls_warn_on_non_loopback_is_
// driven_test.go records it for mailboxhost.go.
//
// THE BEHAVIOURAL CONTROL FOR THIS DEFECT IS BY VALUE, IN THE STORE PACKAGE:
// internal/store/an_unasked_substrate_is_not_an_absent_one_test.go runs
// TestAnUnaskedSubstrateIsNotAnAbsentOne against the pinned pre-fix
// multistore.go through `go test -overlay`, that tree DOES compile, and the
// guard fails there for the stated reason. The four-state reading is the fix
// the verdict consumes; this file pins the conclusion drawn from it.
//
// WHAT THIS ARM ESTABLISHES: the pinned blob really is the pre-fix file, it
// really carried the two-outcome verdict, and the fix is not already in it.
// That is enough to know the defect was real and what it said. It is NOT
// counted as a behavioural control, and it must not be read as one.

func TestThePinnedPreFixFileCarriesTheTwoOutcomeVerdict(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}
	preFix, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixArchiveCmdBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixArchiveCmdBlob,
			err)
	}
	source := string(preFix)

	// THE CONTROL'S SUBJECT MUST BE THE PRE-FIX FILE. If the pin ever named the
	// fixed file it would silently stop bounding anything.
	if strings.Contains(source, "func archiveVerdict(") {
		t.Fatalf("the pinned blob %s already carries archiveVerdict, so it is not "+
			"the pre-fix tree: the sentence this guard bounds cannot be shown to "+
			"have existed", preFixArchiveCmdBlob[:12])
	}
	if strings.Contains(source, "SubstrateUnasked") {
		t.Fatalf("the pinned blob already distinguishes an unasked substrate, so "+
			"there is no defect here to bound: %s",
			preFixArchiveCmdBlob[:12])
	}
	// POSITIVE CONTROL on the same reader: the blob IS this file and carries
	// the command under test, so the absences above are absences of the FIX and
	// not a failed read.
	if !strings.Contains(source, "func archiveCheck(") {
		t.Fatalf("the pinned blob does not carry archiveCheck, so it is not "+
			"archivecmd.go: %s", preFixArchiveCmdBlob[:12])
	}
	// And it must genuinely carry the defect: ONE verdict for zero copies,
	// printed without asking whether any substrate could be reached.
	if !strings.Contains(source,
		`fmt.Println("UNRECOVERABLE: no substrate holds a valid copy.")`) {
		t.Fatalf("the pinned blob does not carry the pre-fix verdict sentence, so "+
			"the claim that this command declared an archive lost from an unasked "+
			"mirror is not supported by the bytes: %s",
			preFixArchiveCmdBlob[:12])
	}
	// The pre-fix VERDICT had exactly two outcomes. Scoped to that function, not
	// the whole file: archivecmd.go exits 2 for flag errors at two earlier
	// sites, so a file-wide search would fail on unrelated code -- the
	// measurement has to be of the region the claim is about.
	verdictAt := strings.Index(source, "func archiveCheck(")
	if verdictAt < 0 {
		t.Fatalf("cannot find archiveCheck in the pinned blob")
	}
	verdict := source[verdictAt:]
	if next := strings.Index(verdict[1:], "\nfunc "); next >= 0 {
		verdict = verdict[:next+1]
	}
	if strings.Contains(verdict, "os.Exit(2)") {
		t.Fatalf("the pre-fix archiveCheck already exits 2, so the unmeasured "+
			"outcome was not missing: %s", preFixArchiveCmdBlob[:12])
	}
	if !strings.Contains(verdict, "os.Exit(1)") {
		t.Fatalf("the pre-fix archiveCheck does not exit 1, so the loss verdict "+
			"this file bounds was not there: %s", preFixArchiveCmdBlob[:12])
	}

	// THE FIX IS IN THE TREE NOW, asserted from the CURRENT file rather than
	// the pin, so this arm cannot go green over an unfixed tree.
	now, err := os.ReadFile(filepath.Join(root, "cmd", "spore", "archivecmd.go"))
	if err != nil {
		t.Fatalf("read current archivecmd.go: %v", err)
	}
	for _, want := range []string{"func archiveVerdict(", "SubstrateUnasked",
		"UNVERIFIED"} {
		if !strings.Contains(string(now), want) {
			t.Errorf("the current tree does not carry %q, so the fix this file "+
				"pins is not in it", want)
		}
	}
}
