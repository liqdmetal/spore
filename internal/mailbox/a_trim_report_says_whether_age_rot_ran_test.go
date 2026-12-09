package mailbox

// BAR 4 (data-at-rest) — A TRIM'S REPORT COULD NOT SAY WHETHER AGE ROT RAN.
//
// THE DEFECT, MEASURED 2026-12-09 at blob 44b38fc4
// -------------------------------------------------
// `Trim` gates its whole age loop on `if ttl > 0`, and `TrimReport` carried no
// field saying whether that gate was open. So the report of a pass that never
// examined a single message for age was BYTE-IDENTICAL to the report of a pass
// that examined every message and found each one young.
//
// Measured by driving the real Trim four ways over a one-message log:
//
//	ttl 30d, message 1h old      kept 1, rotted 0, ... (every count zero)
//	ttl 0,   message 1h old      kept 1, rotted 0, ... BYTE-IDENTICAL
//	ttl 30d, message 400d old    kept 0, rotted 1, ...
//	ttl 0,   message 400d old    kept 1, rotted 0, ... BYTE-IDENTICAL to row 1
//
// Row 4 is the one that costs an operator real mail. A message 400 days past a
// 30-day policy was RETAINED, and the line the daemon printed said
// "kept 1, rotted 0" — the same words as a healthy pass over fresh mail. The
// user believes a retention window is enforced; the report cannot contradict
// them.
//
// WHY THIS IS THE STANDING DEFECT AND NOT A WORDING NIT: `rotted 0` is a ZERO,
// and on this stack a zero must never stand for "we did not look". The
// distinction the fleet keeps closing — probed-and-found-nothing versus
// never-probed — is exactly the distinction these two passes differ by.
//
// RETENTIONTEXTFOR IS NOT A SUBSTITUTE. It states the POLICY once, on the
// daemon's startup line. It cannot speak for an individual pass, and the two
// surfaces answer different questions: what window is configured, and was it
// applied to the file this pass rewrote.
//
// THE REPAIR states it on the report and in the one rendering:
//
//	TrimReport.AgeRotOff  bool
//	String()              "(age rot was OFF for this pass: ...)" when set
//
// A pass over an ABSENT log keeps its own single sentence (NoLog): there was
// nothing to examine at all, so naming a policy state there would be a second
// claim about an empty file.
//
// WHY THE GUARD READS THE FIELD THROUGH reflect
// ----------------------------------------------
// The by-value control recompiles this package against a pre-fix log.go that
// has no AgeRotOff field. An arm writing `rep.AgeRotOff` would then be a BUILD
// ERROR, and a control that dies of a build error has measured the function
// table rather than the behaviour. Reflection is the only way this file can
// express the same assertion against both trees — the technique this package's
// overlay controls already rely on.
//
// THE GUARD MUST LIVE IN A FILE THE OVERLAY DOES NOT REPLACE. This file is not
// replaced; the control below overlays log.go alone. An earlier draft of this
// pin stubbed the guard's own file, so `-run ^TestATrimReportSaysWhetherAgeRotRan$`
// matched NOTHING, the overlay run exited 0, and the control reported "the
// control PASSED on the pre-fix tree" — a vacuous green produced by the pin
// itself. That is the file's own warning, learned the hard way.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// preFixAgeRotLogSHA is a literal BLOB id of internal/mailbox/log.go before this
// fix. Read with `git cat-file blob`; never a revision expression, which would
// move with the branch and make the control measure a different tree tomorrow.
const preFixAgeRotLogSHA = "44b38fc425d33eb9c4733f9334cbd1cfd7e5e7fa"

// ageRotGuardName is the guard the overlay control re-runs by name. It lives in
// THIS file, which the overlay does not touch.
const ageRotGuardName = "TestATrimReportSaysWhetherAgeRotRan"

// ageRotOff reads TrimReport.AgeRotOff by name.
//
// `ok` is false when the field does not exist at all. That is not a parse
// failure to swallow: on the pre-fix tree it IS the defect, and the guard says
// so in those words rather than crashing.
func ageRotOff(rep TrimReport) (value bool, present bool) {
	field := reflect.ValueOf(rep).FieldByName("AgeRotOff")
	if !field.IsValid() {
		return false, false
	}
	return field.Bool(), true
}

// ageRotLog drives one real trim at a chosen window over one message of a
// chosen age and returns the report.
func ageRotLog(t *testing.T, ttl, age time.Duration) TrimReport {
	t.Helper()
	now := time.Now()
	l, err := OpenLog(filepath.Join(t.TempDir(), msgsFile), testLogKey(t))
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	if err := l.Add(Message{
		Kind:       "text",
		TxID:       "undated-probe",
		Text:       "a message whose age decides this pass",
		ReceivedAt: now.Add(-age).Unix(),
	}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	rep, err := l.Trim(now, ttl)
	if err != nil {
		t.Fatalf("Trim(ttl=%s): %v", ttl, err)
	}
	return rep
}

// TestATrimReportSaysWhetherAgeRotRan is THE GUARD. It runs on the fixed tree,
// and under overlay on the pinned pre-fix tree where it must fail.
func TestATrimReportSaysWhetherAgeRotRan(t *testing.T) {
	on := ageRotLog(t, DefaultLogTTL, time.Hour)
	off := ageRotLog(t, 0, time.Hour)

	onOff, onHas := ageRotOff(on)
	offOff, offHas := ageRotOff(off)

	if !onHas || !offHas {
		t.Fatalf("the report has no AgeRotOff field, so a pass that never "+
			"examined a message for age cannot say so -- its rendering is "+
			"indistinguishable from a pass that examined every message and "+
			"found it young. report=%q", off.String())
	}
	if onOff {
		t.Fatalf("a pass with a 30-day window in force claims age rot was off: %q",
			on.String())
	}
	if !offOff {
		t.Fatalf("a pass at ttl 0 — the operator turning rot OFF — does not say "+
			"so, so its report is indistinguishable from a pass that examined "+
			"every message and found it young. report=%q", off.String())
	}

	// THE RENDERED LINE IS THE ARTIFACT AN OPERATOR READS. A correct field under
	// an unchanged printf ships the defect.
	renderedOn := on.String()
	renderedOff := off.String()
	if renderedOn == renderedOff {
		t.Fatalf("a rot-on pass and a rot-off pass render BYTE-IDENTICALLY, so no "+
			"reader can tell which one happened:\n  on : %q\n  off: %q",
			renderedOn, renderedOff)
	}
	if !strings.Contains(renderedOff, "age rot was OFF") {
		t.Fatalf("the off pass does not name its policy state on the line: %q",
			renderedOff)
	}
	if strings.Contains(renderedOn, "age rot was OFF") {
		t.Fatalf("the ON pass claims rot was off: %q", renderedOn)
	}

	// THE FIXTURES THE ARGUMENT RESTS ON, asserted directly.
	rotted := ageRotLog(t, DefaultLogTTL, 400*24*time.Hour)
	if rotted.Rotted != 1 || rotted.Kept != 0 {
		t.Fatalf("the rotted fixture is not what this guard describes: %q",
			rotted.String())
	}
	retained := ageRotLog(t, 0, 400*24*time.Hour)
	if retained.Rotted != 0 || retained.Kept != 1 {
		t.Fatalf("the retained fixture is not what this guard describes: %q",
			retained.String())
	}
	// THE COLLISION THE DEFECT WAS MADE OF, asserted as REPAIRED: a 400-day
	// message retained under ttl 0 used to render byte-identically to fresh mail
	// under a live window, and the pair must now differ.
	if retained.String() == ageRotLog(t, DefaultLogTTL, time.Hour).String() {
		t.Fatalf("a 400-day message retained under ttl 0 still renders exactly "+
			"like a fresh message under a live window, so the defect is back")
	}
}

// TestAGErotOffDoesNotSpeakOverAnAbsentLog keeps the repair from over-reaching:
// a pass over a log that does not exist has nothing to examine, and its own
// single sentence already explains the zeros.
func TestAGErotOffDoesNotSpeakOverAnAbsentLog(t *testing.T) {
	mb, _ := freshMailboxDir(t)
	// TTL 0 IS SET THROUGH THE REAL SETTER, not a private entry point: the
	// operator's only way to reach this state is -log-ttl 0, so the fixture uses
	// the same door.
	mb.SetLogTTL(0)
	rep, err := mb.TrimLog(time.Now())
	if err != nil {
		t.Fatalf("TrimLog: %v", err)
	}
	// NO FIELD IS READ HERE, AND THAT IS DELIBERATE. Two other controls in this
	// package overlay OLDER pre-fix blobs whose TrimReport has no NoLog field at
	// all -- the whole test package is compiled against each of them. An arm
	// reading `rep.NoLog` turned both into build errors on this pin's first full
	// run (TestThePreFixTreeDestroysADecryptableLine and
	// TestThePreFixTreeWasSilentOnTheSameFixture: "rep.NoLog undefined"), which
	// measures nothing. The no-log fact is asserted through the ONE rendering
	// instead, which exists on every version of the struct.
	if !strings.Contains(rep.String(), "no log file existed") {
		t.Fatalf("the fixture is not an absent log: %q", rep.String())
	}
	if strings.Contains(rep.String(), "age rot was OFF") {
		t.Fatalf("an absent log's report also claims a policy state, which is a "+
			"second claim about an empty file: %q", rep.String())
	}
}

// TestTheAgeRotPinIsAimedAtThePreFixArtifact is the by-value control. It reads
// the pinned blob, proves it carries the pre-fix shape, then re-runs THE GUARD
// against it under `go test -overlay`. A guard that passes there is vacuous.
func TestTheAgeRotPinIsAimedAtThePreFixArtifact(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}
	out, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixAgeRotLogSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixAgeRotLogSHA, err)
	}
	source := string(out)

	// Aimed at the right artifact: the pre-fix trim has the age gate and no
	// field naming its state.
	if !strings.Contains(source, "undated := 0") {
		t.Fatalf("the pinned blob does not carry the pre-fix age loop; the pin is "+
			"aimed at the wrong file. blob=%s", preFixAgeRotLogSHA)
	}
	if strings.Contains(source, "AgeRotOff") {
		t.Fatalf("the pinned blob already carries AgeRotOff, so it postdates this "+
			"fix and cannot be a negative control. blob=%s", preFixAgeRotLogSHA)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "log.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix log.go: %v", err)
	}

	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			// log.go ONLY. The guard's own file must stay in the build, or
			// `-run` matches nothing and the control passes for having run no
			// test at all.
			filepath.Join(pkgDir, "log.go"): replacement,
		},
	}
	blob, err := json.Marshal(overlay)
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/mailbox/", "-count=1",
		"-v", "-run", "^"+ageRotGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	// A RUN THAT EXECUTED NO TEST IS NOT A CONTROL. `-v` prints
	// "=== RUN   <name>" only when the guard actually ran, so its absence is
	// checked before the verdict is read at all.
	if !strings.Contains(text, "=== RUN   "+ageRotGuardName) {
		t.Fatalf("the overlay run did not execute %s, so it measured nothing. "+
			"output:\n%s", ageRotGuardName, text)
	}
	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard above is "+
			"vacuous. output:\n%s", text)
	}
	if !strings.Contains(text, "no AgeRotOff field") &&
		!strings.Contains(text, "does not say so") {
		t.Fatalf("the control failed, but not on the guard's own assertion -- it "+
			"measured a build error rather than the defect. output:\n%s", text)
	}
}
