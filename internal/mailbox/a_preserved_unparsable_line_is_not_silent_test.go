// A PASS THAT PRESERVED A READABLE-BUT-UNPARSABLE LINE WAS SILENT.
//
// THE DEFECT, MEASURED 2026-12-22 on DESKTOP-V52NF2O at blob d18224ef by
// driving the real Trim over a log holding one live message and one line
// sealed under the SAME key whose plaintext was
// `not-json-but-the-key-opened-it`:
//
//	TrimReport     kept 1, rotted 0, undated 0, corrupt 1, dropped 0,
//	               unreadable 0, reclaimed 0, future 0, reencrypted 0,
//	               unparsed 1
//	bytes          266 -> 266   (the line is PRESERVED verbatim)
//	Preserved()    false
//	trimAlertLine  ""
//
// TrimReport has TWO preserved classes and counted both, but the predicate
// that decides whether a daemon speaks read only one:
//
//	Unreadable -- shaped like a sealed record, the key will NOT open it.
//	              Wrong or rotated key. Remedy: find the key.
//	Unparsed   -- the key DID open it, the plaintext is not a Message.
//	              Recoverable bytes, our reader is at fault. Fix the reader.
//
// `Preserved()` was `Unreadable - Reclaimed > 0`, so the second class never
// reached it. cmd/spore/trimalert.go speaks only when
// `Lost() || Repaired() || Preserved()`, so a pass that preserved a recoverable
// record said NOTHING -- while `RetentionTextFor` states, in the same tree,
// that this class is kept FOR EVER and that no flag reaches it. The one class
// with no operator control was also the one class the alert could not see.
//
// WHY IT IS NOT COSMETIC. The two remedies are opposite, and an operator told
// nothing can act on neither. Silence here reads as "clean pass", which is this
// repository's standing defect in its worst direction: absent published as zero.
//
// EVERY MEMBER IS READ BY NAME, THROUGH reflect.
//
// This is not defensive style, it is a compile requirement. `go test -overlay`
// compiles EVERY test file in this package against the pinned blob a control
// swaps in, and several existing controls in `internal/mailbox` overlay `log.go`
// blobs that predate `Unparsed`, `Reclaimed`, `Preserved()` and `Repaired()`.
// A direct reference here turns those controls into BUILD FAILURES, and a
// control that dies of a compile error has measured nothing -- measured this
// run: nine existing pre-fix arms failed with `rep.Unparsed undefined` and
// `unknown field Unparsed` until every member below moved to reflect.
//
// THE ARMS. A real Trim pass must report Preserved()=true and must not report
// Lost(); the three-way split must survive so the fix cannot be "always speak";
// and the pre-fix tree must be SILENT on the same fixture, driven through
// `go test -overlay` so the control measures the shipped artifact rather than a
// copy of it.
package mailbox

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

// preFixPreservedLogSHA is internal/mailbox/log.go as it stood at HEAD before
// this change. LITERAL, never `HEAD:internal/mailbox/log.go`: committing the
// fix moves HEAD onto the fixed tree and every by-value arm would compare the
// fix to itself.
const preFixPreservedLogSHA = "d18224ef4d7e4082d07c2084247c70aacc9623fd"

// preFixPreservedSentinel appears only AFTER the fix, so its absence from the
// pinned blob proves the control is aimed at a tree that still has the defect.
const preFixPreservedSentinel = "|| r.Unparsed > 0"

// preservedGuardName is the guard the overlay control re-runs by name.
const preservedGuardName = "TestAPreservedUnparsableLineIsNotSilent"

// preservedRetentionWindow is a literal rather than DefaultLogTTL so this file
// does not depend on a constant an older overlaid blob might not declare.
const preservedRetentionWindow = 30 * 24 * time.Hour

// trimFieldOf reads a TrimReport counter BY NAME, returning ok=false when the
// overlaid blob has no such field. Absence is distinguishable from zero, which
// is the whole point: a caller must be able to say "this build does not report
// the class" rather than reading a missing field as 0.
func trimFieldOf(rep TrimReport, name string) (int, bool) {
	f := reflect.ValueOf(rep).FieldByName(name)
	if !f.IsValid() {
		return 0, false
	}
	return int(f.Int()), true
}

// trimCallOf calls a bool method on TrimReport BY NAME, for the same reason.
func trimCallOf(rep TrimReport, name string) (bool, bool) {
	m := reflect.ValueOf(rep).MethodByName(name)
	if !m.IsValid() {
		return false, false
	}
	out := m.Call(nil)
	if len(out) != 1 || out[0].Kind() != reflect.Bool {
		return false, false
	}
	return out[0].Bool(), true
}

// trimReportOf builds a TrimReport through reflection, setting only the fields
// the overlaid blob actually has. A struct literal naming a field an old blob
// lacks is a compile error, which is exactly the failure mode this file must
// not cause in its neighbours' overlay controls.
func trimReportOf(t *testing.T, fields map[string]int) TrimReport {
	t.Helper()
	v := reflect.New(reflect.TypeOf(TrimReport{})).Elem()
	for name, value := range fields {
		f := v.FieldByName(name)
		if !f.IsValid() || !f.CanSet() {
			continue
		}
		f.SetInt(int64(value))
	}
	return v.Interface().(TrimReport)
}

// unparsablePreservedFixture builds a log with one live message and one line
// this key DECRYPTS whose plaintext is not a Message. It returns the log and
// its path, because a test must read the bytes to prove the line survived and
// must not reach for a struct field an overlaid blob may not have.
func unparsablePreservedFixture(t *testing.T) (*MessageLog, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	l, err := OpenLog(path, key)
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	if err := l.Add(Message{TxID: "live-preserved-alert", Kind: "text",
		Text: "the live message", ReceivedAt: time.Now().Unix()}); err != nil {
		t.Fatalf("Add live: %v", err)
	}
	line, err := l.sealLine([]byte("not-json-but-the-key-opened-it"))
	if err != nil {
		t.Fatalf("sealLine: %v", err)
	}
	fh, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, err := fh.Write(append(line, '\n')); err != nil {
		fh.Close()
		t.Fatalf("append unparsable line: %v", err)
	}
	if err := fh.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return l, path
}

// TestAPreservedUnparsableLineIsNotSilent is THE LOAD-BEARING ARM.
//
// THE PRESERVED CHECK COMES FIRST ON PURPOSE. On the pre-fix blob this is the
// assertion that fires -- `Preserved()` exists, reads only the seal-shaped
// class, and answers false here -- so the overlay control below can require
// this guard's OWN message rather than a build error. Ordering the premise
// first would have made the control fail for a reason this arm does not own.
//
// It fires even on a blob with no `Unparsed` field at all, because the loss and
// preserved checks go through reflect and the counter is only consulted AFTER
// the predicate has already been judged.
func TestAPreservedUnparsableLineIsNotSilent(t *testing.T) {
	l, path := unparsablePreservedFixture(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read before: %v", err)
	}
	rep, err := l.Trim(time.Now(), preservedRetentionWindow)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read after: %v", err)
	}

	// THE GUARD. Nothing was destroyed, so Lost() must stay false -- an alert
	// that calls a preservation a loss sends an operator looking for a bug in
	// retention instead of a bug in the reader -- and the pass must still be an
	// alert, because it preserved a record the operator cannot otherwise see.
	if lost, ok := trimCallOf(rep, "Lost"); !ok {
		t.Fatalf("TrimReport has no Lost(); the fixture is aimed at the wrong "+
			"artifact: %v", rep)
	} else if lost {
		t.Fatalf("a pass that destroyed nothing reports Lost()=true: %v", rep)
	}
	if preserved, ok := trimCallOf(rep, "Preserved"); !ok {
		t.Fatalf("TrimReport has no Preserved(); the fixture is aimed at the "+
			"wrong artifact: %v", rep)
	} else if !preserved {
		t.Fatalf("a pass that preserved a recoverable unparsable line reports "+
			"Preserved()=false, so trimAlertLine prints nothing and the daemon "+
			"is silent about a class no flag can reach: %v", rep)
	}

	// PREMISE, stated after the guard so the control's failure is the guard's
	// own and not this check's: the fixture really is the preserve case, and
	// the line really did survive byte for byte.
	if n, ok := trimFieldOf(rep, "Unparsed"); !ok {
		t.Fatalf("this build does not report TrimReport.Unparsed, so it cannot "+
			"distinguish the readable-but-unparsable class: %v", rep)
	} else if n != 1 {
		t.Fatalf("premise failed: Unparsed = %d, want 1 (the key opened the line "+
			"and its plaintext was not a message): %v", n, rep)
	}
	if len(before) != len(after) {
		t.Fatalf("premise failed: %d bytes -> %d, so the line was NOT preserved "+
			"verbatim and this arm measures a different case: %v",
			len(before), len(after), rep)
	}
}

// TestTheSilenceWasNotALossAndNotACleanPass pins the three-way split, so the
// fix cannot be read as "make Preserved always true".
func TestTheSilenceWasNotALossAndNotACleanPass(t *testing.T) {
	mustPreserved := func(label string, rep TrimReport) {
		t.Helper()
		got, ok := trimCallOf(rep, "Preserved")
		if !ok {
			t.Fatalf("%s: this build has no Preserved(); the arm is aimed at the "+
				"wrong artifact", label)
		}
		if !got {
			t.Fatalf("%s: not reported as preserved: %v", label, rep)
		}
	}

	// The class this fix adds.
	mustPreserved("unparsable preserved line",
		trimReportOf(t, map[string]int{"Kept": 1, "Corrupt": 1, "Unparsed": 1}))

	// The OTHER preserved class must keep working: this fix adds a class, it
	// does not replace one.
	mustPreserved("sealed-shaped preserved line",
		trimReportOf(t, map[string]int{"Kept": 1, "Corrupt": 1, "Unreadable": 1}))

	// A preservation is not a loss. An alert that says "destroyed" here sends
	// an operator hunting retention bugs for a reader bug.
	unparsable := trimReportOf(t,
		map[string]int{"Kept": 1, "Corrupt": 1, "Unparsed": 1})
	if lost, ok := trimCallOf(unparsable, "Lost"); ok && lost {
		t.Fatalf("an unparsable preserved line is reported as a loss: %v",
			unparsable)
	}

	// A clean pass stays SILENT. Without this arm the fix above could be
	// satisfied by making every pass loud.
	clean := trimReportOf(t, map[string]int{"Kept": 3})
	for _, name := range []string{"Preserved", "Lost", "Repaired"} {
		if got, ok := trimCallOf(clean, name); ok && got {
			t.Fatalf("a clean pass answers %s()=true: %v", name, clean)
		}
	}

	// Reclaimed lines are gone and belong on the Loss side, never Preserved.
	reclaimed := trimReportOf(t, map[string]int{
		"Corrupt": 1, "Unreadable": 1, "Reclaimed": 1})
	if got, ok := trimCallOf(reclaimed, "Preserved"); ok && got {
		t.Fatalf("a reclaimed line is still reported as preserved: %v", reclaimed)
	}
}

// TestThePreFixTreeWasSilentOnTheSameFixture is the NEGATIVE CONTROL, by value.
// It overlays the pinned pre-fix source through `go test -overlay` and requires
// THE GUARD to fail on its own assertion.
func TestThePreFixTreeWasSilentOnTheSameFixture(t *testing.T) {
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
		preFixPreservedLogSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v",
			preFixPreservedLogSHA, err)
	}
	source := string(out)
	// The pin must be aimed at the artifact it claims: the pre-fix predicate is
	// the bare subtraction, and the fix's sentinel must be gone from it.
	if !strings.Contains(source, "return r.Unreadable-r.Reclaimed > 0\n") {
		t.Fatalf("the pinned blob does not carry the pre-fix Preserved() body; "+
			"the pin is aimed at the wrong artifact. blob=%s",
			preFixPreservedLogSHA)
	}
	if strings.Contains(source, preFixPreservedSentinel) {
		t.Fatalf("the pinned blob already carries the fix, so it cannot be a "+
			"negative control. blob=%s", preFixPreservedLogSHA)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "log.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix log.go: %v", err)
	}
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
		"-run", "^"+preservedGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard above is "+
			"vacuous. output:\n%s", text)
	}
	if !strings.Contains(text, "Preserved()=false") {
		t.Fatalf("the control failed, but not on the guard's own assertion -- so "+
			"it measured a build error rather than the defect. output:\n%s", text)
	}
}
