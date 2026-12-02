package mailbox

// A trim that PRESERVED every byte reported that it DESTROYED mail.
//
// # THE MEASUREMENT
//
// MEASURED 2026-12-10 at ed761f4 on a log holding 1 live message and 3
// sealed-shaped lines no key in force could open:
//
//	lines on disk 4 -> 4      (every byte preserved, verbatim)
//	kept 1, rotted 0, undated 0, corrupt 3, unreadable 3, reclaimed 0
//	Lost() = true
//
// `Lost()` is what trimalert.go uses to decide whether a daemon speaks, so the
// one alert channel in the product said a pass had destroyed mail on a pass
// that destroyed none. Against genuine garbage it said the same thing, and the
// operator's next move differs completely: hunt the key, or accept the loss.
//
// # WHY IT HAPPENED
//
// TrimReport.Corrupt is a HEALTH signal -- how many lines would not read. It
// counts TWO outcomes with opposite remedies: a sealed-shaped line that was
// PRESERVED (wrong or rotated key: find the key) and a line that was neither
// seal nor JSON (nothing can ever recover it: it is gone). Lost() read Corrupt,
// so the health signal was standing in for the destructive one.
//
// # THE SECOND DEFECT, measured on the same pass
//
// With reclaim on, the SAME 3 lines were described twice, in opposite terms, in
// one sentence:
//
//	"(unreadable: 3 of those lines ... were PRESERVED rather than dropped ...)"
//	"(reclaimed: 3 sealed-shaped line(s) ... were DESTROYED because
//	 reclaim-unreadable is on ...)"
//
// Unreadable and Reclaimed are the same set seen from both sides; a renderer
// that emits both counts must not assert preserved-of-3 and destroyed-of-3.
//
// # THE FIX (and what deliberately did NOT change)
//
//   - `Corrupt` keeps its meaning, because every consumer that asks "can I read
//     this log" (CorruptLines, CorruptLogLines, the mailbox-list surface) is
//     asking the health question and reading the right number.
//   - `Dropped` is the destructive half: corrupt lines this pass removed, i.e.
//     those that were not sealed-shaped.
//   - `TrimReport.Preserved()` is a THIRD class beside Lost and Repaired:
//     nothing destroyed, nothing rewritten, and still the most urgent thing a
//     mailbox can report. Before this, the wrong-key alarm was loud only by
//     accident, because Lost() read the wrong field.
//
// # THE CONTROL IS BY VALUE
//
// Every arm below reads `TrimReport.Dropped` and `TrimReport.Preserved` through
// reflection, so this file COMPILES against the pre-fix source, where both are
// absent, and fails there as an assertion instead of a build error. The two
// load-bearing arms use only `Lost()` and `String()`, which exist on both
// trees, so the control measures behaviour rather than a missing symbol. Run
// with `go test -overlay` against blob 637e638e (the pre-fix log.go): the arms
// marked CONTROL-BITING fail, and they must.

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// droppedOf reads TrimReport.Dropped by name. Returns -1 when the field is
// absent, which makes every guard below FAIL on the pre-fix tree by value --
// never skip, because a skipped control bounds nothing.
func droppedOf(rep TrimReport) int {
	f := reflect.ValueOf(rep).FieldByName("Dropped")
	if !f.IsValid() {
		return -1
	}
	return int(f.Int())
}

// preservedOf calls TrimReport.Preserved() by name, same convention.
func preservedOf(rep TrimReport) bool {
	m := reflect.ValueOf(rep).MethodByName("Preserved")
	if !m.IsValid() {
		return false
	}
	out := m.Call(nil)
	return out[0].Bool()
}

// repairedOf calls TrimReport.Repaired() by name, same reason.
func repairedOf(rep TrimReport) bool {
	m := reflect.ValueOf(rep).MethodByName("Repaired")
	if !m.IsValid() {
		return false
	}
	return m.Call(nil)[0].Bool()
}

// writeGarbageLog seeds one live message plus `garbage` lines that are neither
// a legacy JSON record nor shaped like a sealed one -- nothing can recover
// them, so removing them is a real and correct loss.
func writeGarbageLog(t *testing.T, garbage int) (*MessageLog, string) {
	t.Helper()
	l, path := newTestLog(t)
	if err := l.Add(msg("tx-live", "hello", time.Now().Unix())); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < garbage; i++ {
		if _, err := f.WriteString("!!!neither-json-nor-sealed!!!\n"); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenLog(path, testLogKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return reopened, path
}

func lineCount(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(raw), "\n")
}

// CONTROL-BITING. The headline fact: a pass that preserved every byte must not
// claim a loss.
func TestAPreservedLineIsNotARecordedLoss(t *testing.T) {
	l, path := logWithBacklog(t, 3)

	before := lineCount(t, path)
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	after := lineCount(t, path)

	// PREMISE, asserted so the guard below cannot pass over a fixture that did
	// not actually preserve anything.
	if before != after {
		t.Fatalf("premise failed: the pass changed the file (%d lines -> %d), so "+
			"nothing was preserved and the guard below measures something else: %s",
			before, after, rep)
	}
	if rep.Unreadable != 3 {
		t.Fatalf("premise failed: expected 3 preserved sealed-shaped lines, report "+
			"says %d: %s", rep.Unreadable, rep)
	}

	if rep.Lost() {
		t.Fatalf("a pass that preserved all %d line(s) -- none destroyed, file %d "+
			"lines before and after -- reports Lost()=true, and trimalert.go speaks "+
			"only when Lost() or Repaired() or Preserved() is set, so the daemon "+
			"announced a destruction that did not happen: %s", rep.Unreadable, before, rep)
	}
	if got := droppedOf(rep); got != 0 {
		t.Fatalf("Dropped = %d on a pass that dropped no line: %s", got, rep)
	}
	if !preservedOf(rep) {
		t.Fatalf("the pass preserved %d unopenable line(s) and does not report "+
			"Preserved(): the wrong-key alarm has no reason to fire: %s",
			rep.Unreadable, rep)
	}
}

// The counter-arm: genuine garbage IS a loss, and the surface must keep saying
// so. Without this arm the fix above could be satisfied by never reporting a
// loss at all.
func TestGenuineGarbageIsStillARecordedLoss(t *testing.T) {
	l, path := writeGarbageLog(t, 3)

	before := lineCount(t, path)
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	after := lineCount(t, path)

	// PREMISE: this fixture really did remove lines.
	if after >= before {
		t.Fatalf("premise failed: %d lines -> %d, so nothing was dropped and this "+
			"arm measures nothing: %s", before, after, rep)
	}
	if !rep.Lost() {
		t.Fatalf("a pass that removed %d unrecoverable line(s) reports Lost()=false: %s",
			before-after, rep)
	}
	if got := droppedOf(rep); got != 3 {
		t.Fatalf("Dropped = %d, want 3 (the lines nothing could recover): %s", got, rep)
	}
	if preservedOf(rep) {
		t.Fatalf("nothing was preserved, yet Preserved() is true: %s", rep)
	}
}

// Both kinds on one pass: the report must count each apart, because the two
// remedies are opposite and an operator acts on the split.
func TestDroppedAndPreservedAreCountedApart(t *testing.T) {
	l, path := logWithBacklog(t, 2)
	_ = l
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := f.WriteString("!!!neither-json-nor-sealed!!!\n"); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenLog(path, testLogKey(t))
	if err != nil {
		t.Fatal(err)
	}

	rep, err := reopened.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Unreadable != 2 || rep.Corrupt != 5 {
		t.Fatalf("premise failed: want 2 preserved and 5 total unreadable, got %d and "+
			"%d: %s", rep.Unreadable, rep.Corrupt, rep)
	}
	if got := droppedOf(rep); got != 3 {
		t.Fatalf("Dropped = %d, want 3 (the garbage only; the 2 sealed-shaped lines "+
			"were preserved and are not a loss): %s", got, rep)
	}
	if !rep.Lost() || !preservedOf(rep) {
		t.Fatalf("a pass that both dropped 3 and preserved 2 must report both facts; "+
			"Lost()=%v Preserved()=%v: %s", rep.Lost(), preservedOf(rep), rep)
	}
}

// CONTROL-BITING. The same set must not be called preserved and destroyed in
// one sentence.
func TestReclaimedLinesAreNotAlsoCalledPreserved(t *testing.T) {
	l, _ := logWithBacklog(t, 3)
	setReclaim(t, l, true)

	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	// PREMISE: the reclaim actually ran on the lines this arm is about.
	reclaimed, unreadable := reclaimedOf(t, rep), rep.Unreadable
	if reclaimed != 3 || unreadable != 3 {
		t.Fatalf("premise failed: want 3 reclaimed of 3 unreadable, got %d of %d: %s",
			reclaimed, unreadable, rep)
	}

	rendered := rep.String()
	if strings.Contains(rendered, "PRESERVED") {
		t.Fatalf("the pass DESTROYED the very lines it calls PRESERVED; one sentence "+
			"asserts both of one set, so the operator cannot tell what happened to "+
			"them: %q", rendered)
	}
	if !strings.Contains(rendered, "DESTROYED") {
		t.Fatalf("the pass destroyed %d line(s) and the rendering does not say so: %q",
			reclaimed, rendered)
	}
}

// And the converse, so the arm above cannot be satisfied by dropping the
// preservation clause entirely.
func TestAPreservingPassStillSaysPreserved(t *testing.T) {
	l, _ := logWithBacklog(t, 3)
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	rendered := rep.String()
	if !strings.Contains(rendered, "PRESERVED") {
		t.Fatalf("a pass that preserved %d unopenable line(s) does not say so, so a "+
			"wrong or rotated key reads like ordinary corruption: %q",
			rep.Unreadable, rendered)
	}
	if strings.Contains(rendered, "DESTROYED") {
		t.Fatalf("nothing was destroyed and the rendering claims otherwise: %q", rendered)
	}
}

// The count line must state Dropped even at zero, for the same reason every
// other count does: a zero that is absent reads as unmeasured.
func TestTheRenderStatesDroppedSeparately(t *testing.T) {
	l, _ := writeGarbageLog(t, 2)
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	rendered := rep.String()
	if !strings.Contains(rendered, fmt.Sprintf("dropped %d", droppedOf(rep))) {
		t.Fatalf("the render does not state the dropped count %d, so a reader cannot "+
			"separate the loss from the preservation: %q", droppedOf(rep), rendered)
	}

	// And a clean pass still states it as a zero.
	clean := TrimReport{Kept: 2}
	if !strings.Contains(clean.String(), "dropped 0") {
		t.Fatalf("a clean pass does not state `dropped 0`, so zero and unmeasured "+
			"look alike: %q", clean.String())
	}
}

// The wrong-key pass must reach the daemon. This is the arm that keeps the
// third class honest: it is NOT a loss and it is NOT a repair, and it must
// still be loud.
func TestAWrongKeyPassIsStillSomethingToReport(t *testing.T) {
	l, _ := logWithBacklog(t, 3)
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Lost() || repairedOf(rep) {
		t.Fatalf("premise failed: this fixture is neither a loss nor a repair "+
			"(Lost=%v Repaired=%v), so it cannot show the third class: %s",
			rep.Lost(), repairedOf(rep), rep)
	}
	if !preservedOf(rep) {
		t.Fatalf("a pass where every line would not open under the key in force "+
			"reports nothing at all, so the single most urgent mailbox condition is "+
			"silent: %s", rep)
	}
}

// The disqualifying control: the pre-fix tree must fail the headline arm by
// value rather than by a missing symbol.
func TestThePreFixTreeWouldFailHere(t *testing.T) {
	// This arm states the premise the overlay run depends on, so a later reader
	// who sees the control fail knows it failed for the reason claimed.
	if _, ok := reflect.TypeOf(TrimReport{}).FieldByName("Dropped"); !ok {
		t.Fatalf("this tree has no TrimReport.Dropped, so the guards above fall " +
			"through to their absent-field sentinel and the control measures a " +
			"missing symbol rather than a wrong verdict")
	}
	if _, ok := reflect.TypeOf(TrimReport{}).MethodByName("Preserved"); !ok {
		t.Fatalf("this tree has no TrimReport.Preserved")
	}
	// And the field must be wired to real behaviour, not merely declared: a
	// struct field no trim pass ever sets would pass every arm above by being
	// uniformly zero. This drives a real trim and requires a NON-ZERO Dropped,
	// which a declared-but-unwired field cannot produce.
	l, _ := writeGarbageLog(t, 1)
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	if droppedOf(rep) <= 0 {
		t.Fatalf("a pass that removed a recoverable-nothing line reports Dropped=%d; "+
			"the field is declared but not wired to the trim it describes, so every "+
			"arm above would pass by reading a constant zero: %s", droppedOf(rep), rep)
	}
}
