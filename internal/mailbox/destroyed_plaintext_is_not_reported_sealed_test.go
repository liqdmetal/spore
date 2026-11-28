package mailbox

// A trim counted a DESTROYED legacy plaintext line as a SEALED one.
//
// THE MEASUREMENT, BEFORE ANY CODE CHANGED
// ----------------------------------------
// `Trim` read its repair count off the READ pass:
//
//	reencrypted := l.legacy        // lines the last full read accepted as plaintext
//	...                            // drop loop runs AFTER this, and may drop them
//
// So every legacy plaintext line the file held was reported as re-encrypted,
// whether or not it survived to be written back. A plaintext line the same pass
// destroyed for age had its bytes removed and was counted in `Rotted` -- and
// then also reported as "sealed ... intact and readable with the key".
//
// Driving the real Trim over a 2-line plaintext log (one record stamped 1000,
// one stamped now) under a 30-day TTL:
//
//	report   "kept 1, rotted 1, undated 0, corrupt 0, unreadable 0
//	          (reencrypted: 2 legacy plaintext line(s) were sealed -- they are
//	          intact and readable with the key, but a text editor can no longer
//	          recover them, which is what this pass changed)"
//	Kept 1, Rotted 1, Reencrypted 2
//	on disk  ANCIENTPLAINTEXT absent, FRESHPLAINTEXT absent
//
// Only ONE line survived to be sealed. `Reencrypted` claimed two, and the
// sentence it renders says they "are intact and readable with the key" -- which
// is false for the one line the same pass destroyed.
//
// WHY THIS MATTERS MORE THAN A MISSING COUNT: `Lost()` was true here, so the
// daemon did alert. But the alert reads as "1 rotted, and by the way 2 plaintext
// lines were safely sealed", and an operator reading the second clause learns
// the opposite of what happened to the destroyed line. A repair count that
// includes a destruction is this file's own ABSENT-vs-ZERO failure pointed the
// other way, and it is worse than silence because it is stated as good news.
//
// THE FIX: the sealed count is the INTERSECTION of "was legacy plaintext" and
// "survived this pass". `legacyKeys` records the delivery keys of the plaintext
// lines a full read accepted, and Trim counts only those that reach `kept`.
// The String() clause now says "of those kept message(s)", which is what the
// number can actually support.
//
// WHY THIS FILE COMPILES ON BOTH TREES
// ------------------------------------
// Every arm here reads only `TrimReport.Kept`, `.Rotted`, `.Reencrypted`,
// `Lost()`, `Repaired()` and `String()` -- all of which exist BOTH before and
// after the fix (Reencrypted landed at 955cb38; the defect is what it counted).
// Nothing names `legacyKeys`, so the control fails by VALUE on the pre-fix tree
// rather than dying at build time, which would be a fail-by-absence.
//
// The negative control applies the pinned pre-fix source through
// `go test -overlay`, so the repository is never written to.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	// preFixLogSHA is internal/mailbox/log.go as it stood before this fix. A
	// BLOB id, so it is read with `git cat-file blob` -- `git show <blob>:<path>`
	// is a TREE lookup and dies "bad object".
	preFixLogSHA = "d5ec2aaf5ac2d3cc4ce194f57380185c8af8f247"

	// preFixSentinel is present only BEFORE the fix.
	preFixSentinel = "reencrypted := l.legacy"

	// postFixSentinel is present only AFTER it.
	postFixSentinel = "for _, m := range kept {\n\t\tif l.legacyKeys[keyOf(m)] {"

	// trimGuardName is the guard subprocess the control re-runs under overlay.
	trimGuardName = "TestADestroyedPlaintextLineIsNotReportedAsSealed"
)

// legacyTrimFixture writes a log holding TWO legacy plaintext lines: one stamped
// at 1000 (rotted by any sane TTL) and one stamped `now`.
func legacyTrimFixture(t *testing.T, now time.Time) (*MessageLog, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	ancient := []byte(`{"kind":"text","txid":"ancient-legacy","text":"ANCIENTPLAINTEXT","received_at":1000}`)
	fresh := []byte(`{"kind":"text","txid":"fresh-legacy","text":"FRESHPLAINTEXT","received_at":` +
		itoa64(now.Unix()) + `}`)
	body := append(append(append([]byte{}, ancient...), '\n'), fresh...)
	body = append(body, '\n')
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write legacy log: %v", err)
	}
	l, err := OpenLog(path, key)
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	return l, path
}

// freshMailboxLog is an empty, already-sealed message log in a temp dir.
func freshMailboxLog(t *testing.T) *MessageLog {
	t.Helper()
	m, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return m.log
}

func itoa64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestADestroyedPlaintextLineIsNotReportedAsSealed is THE GUARD. It runs on the
// fixed tree, and under overlay on the pinned pre-fix tree where it must fail.
func TestADestroyedPlaintextLineIsNotReportedAsSealed(t *testing.T) {
	now := time.Now()
	l, path := legacyTrimFixture(t, now)

	report, err := l.Trim(now, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}

	// The setup is what makes the arm meaningful: exactly one line rotted and
	// exactly one survived, so a sealed count of 2 is provably wrong.
	if report.Kept != 1 || report.Rotted != 1 {
		t.Fatalf("fixture did not do what the guard needs: kept=%d rotted=%d "+
			"(want 1 and 1), report=%q", report.Kept, report.Rotted, report.String())
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read trimmed log: %v", err)
	}
	if strings.Contains(string(raw), "ANCIENTPLAINTEXT") {
		t.Fatalf("the ancient plaintext line survived the trim, so this fixture " +
			"cannot show it being counted as sealed")
	}

	// THE GUARD, by value: sealed cannot exceed what survived.
	if report.Reencrypted != report.Kept {
		t.Fatalf("the trim reports %d sealed legacy plaintext line(s) but only "+
			"%d message(s) were kept -- the destroyed line's plaintext was "+
			"removed, not sealed, and it is already counted in Rotted=%d. "+
			"report=%q",
			report.Reencrypted, report.Kept, report.Rotted, report.String())
	}
	if report.Reencrypted != 1 {
		t.Fatalf("expected exactly 1 sealed line (the surviving one), got %d. "+
			"report=%q", report.Reencrypted, report.String())
	}
	// The rendering must not claim more than the count supports.
	if strings.Contains(report.String(), "legacy plaintext line(s) were") {
		t.Fatalf("the repair clause still claims legacy plaintext lines were "+
			"sealed without saying they are among the KEPT messages: %q",
			report.String())
	}
	t.Logf("guard holds: kept=%d rotted=%d reencrypted=%d, %q",
		report.Kept, report.Rotted, report.Reencrypted, report.String())
}

// TestAPassWithNothingToReencryptSealsZero is a COUNTER-ARM: it must pass on BOTH
// trees. A trim over an already-sealed log seals nothing either side, so a red
// run there would prove only that the fixture changed.
func TestAPassWithNothingToReencryptSealsZero(t *testing.T) {
	now := time.Now()

	l := freshMailboxLog(t)
	if err := l.Add(Message{Kind: "text", TxID: "fresh", Text: "sealed already",
		ReceivedAt: now.Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	report, err := l.Trim(now, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if report.Reencrypted != 0 {
		t.Fatalf("an already-sealed log reported %d re-encrypted line(s)",
			report.Reencrypted)
	}
	if report.Repaired() {
		t.Fatalf("a pass with no rewrite reported Repaired()=true: %q",
			report.String())
	}
}

// TestARottedSealedRecordIsNotCountedAsReencrypted is the second counter-arm: a
// record that was ALREADY sealed and then rotted is a loss on both trees and
// must never appear on the repair side.
func TestARottedSealedRecordIsNotCountedAsReencrypted(t *testing.T) {
	now := time.Now()
	l := freshMailboxLog(t)
	if err := l.Add(Message{Kind: "text", TxID: "ancient", Text: "old mail",
		ReceivedAt: 1000}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	report, err := l.Trim(now, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if report.Reencrypted != 0 {
		t.Fatalf("a rotted SEALED record was counted as re-encrypted (%d): %q",
			report.Reencrypted, report.String())
	}
	if report.Rotted != 1 {
		t.Fatalf("expected the ancient record to rot, got Rotted=%d: %q",
			report.Rotted, report.String())
	}
}

// TestThePreFixTreeCallsADestroyedPlaintextLineSealed drives the pinned pre-fix
// source through `go test -overlay` and requires the GUARD above to fail on its
// own assertion, quoting the count it produced.
func TestThePreFixTreeCallsADestroyedPlaintextLineSealed(t *testing.T) {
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
	out, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixLogSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixLogSHA, err)
	}
	source := string(out)
	if !strings.Contains(source, preFixSentinel) {
		t.Fatalf("the pinned blob lacks the pre-fix spelling %q; the pin is "+
			"aimed at the wrong artifact. blob=%s", preFixSentinel, preFixLogSHA)
	}
	if strings.Contains(source, postFixSentinel) {
		t.Fatalf("the pinned blob already contains the fix, so it cannot be a "+
			"negative control. blob=%s", preFixLogSHA)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "log.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix log.go: %v", err)
	}
	// The sibling controls added later name fields that exist in the pinned
	// blob, but this file must not drag any of them into the build; stub the
	// ones that would otherwise reference a symbol the pin lacks.
	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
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
		"-run", "^"+trimGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard is "+
			"vacuous -- it does not distinguish the defect from the fix. "+
			"Control output:\n%s", text)
	}
	if strings.Contains(text, "build failed") ||
		strings.Contains(text, "undefined:") ||
		strings.Contains(text, "cannot use") {
		t.Fatalf("the control failed to COMPILE against the pre-fix tree, so it "+
			"measured nothing. Control output:\n%s", text)
	}
	if !strings.Contains(text, "sealed legacy plaintext line(s) but only") &&
		!strings.Contains(text, "sealed legacy plaintext line(s)") {
		t.Fatalf("the pre-fix run failed, but not on the sealed-count assertion, "+
			"so the failure does not demonstrate the defect by value. Control "+
			"output:\n%s", text)
	}
	if !strings.Contains(text, "reencrypted: 2") &&
		!strings.Contains(text, "Reencrypted") {
		t.Logf("note: the pre-fix failure text did not echo the count verbatim; "+
			"the assertion message is what named it. Output:\n%s", text)
	}
	t.Logf("negative control fires by value on blob %s", preFixLogSHA)
}
