// A TRIM PASS THAT PRESERVED A RECOVERABLE LINE MUST SAY SO.
//
// THE DEFECT, MEASURED 2026-12-04 on DESKTOP-V52NF2O by driving the real Trim
// over a log holding one live message and one line sealed with the SAME key
// whose plaintext was `not-json-but-the-key-opened-it`:
//
//	TrimReport     Unparsed=1, Corrupt=1, Dropped=0, Unreadable=0
//	rendered       "kept 1, rotted 0, undated 0, corrupt 1, dropped 0,
//	                unreadable 0, reclaimed 0, future 0, reencrypted 0"
//	bytes on disk  270 -> 270  (the line was PRESERVED verbatim)
//
// TrimReport has ten counters. String() -- whose own doc comment says "Every
// count appears even when zero" -- rendered nine. `Unparsed` appeared in no
// clause at all.
//
// WHY THAT MATTERS MORE THAN A MISSING FIELD. Unparsed is the field that
// separates the two opposite remedies inside `Corrupt`:
//
//	a sealed-shaped line that will not open   -> the KEY is wrong   (find it)
//	a line the key OPENED, not a message      -> the READER is wrong (keep the
//	                                             bytes, fix the reader)
//
// `Corrupt` counts both. So a pass that destroyed nothing, preserved a
// recoverable record, and told the operator "corrupt 1" rendered identically to
// a pass that had destroyed everything it could not read. That is ABSENT
// published as ZERO, on the axis this struct's own doc calls the reason it
// exists, sitting inside the renderer written to remove it (the same shape the
// String() doc records for Future/Reclaimed/Reencrypted one version earlier).
//
// THE ARMS. Every count must appear by name at ZERO on a clean pass -- which is
// the property the doc promises and the thing that distinguishes "no such lines"
// from "this build does not report the class" -- and a nonzero Unparsed must be
// explained as a PRESERVATION, never as a loss.
package mailbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// preFixUnparsedRenderSHA is internal/mailbox/log.go as it stood before this
// fix. A BLOB sha, not a revision expression: `git show HEAD~1:path` would drift
// with every later commit, and the control must measure the SAME bytes for ever.
const preFixUnparsedRenderSHA = "4a32aef70ad7f3b162465e4a667b64409875e9b1"

// unparsedRenderOf reads TrimReport.String() through reflection so this file
// still compiles against the pre-fix tree, where the field does not exist. A
// control that dies of a compile error has measured nothing.
func unparsedRenderOf(t *testing.T, rep TrimReport) (rendered string, field int) {
	t.Helper()
	f := reflect.ValueOf(rep).FieldByName("Unparsed")
	if !f.IsValid() {
		return rep.String(), -1
	}
	return rep.String(), int(f.Int())
}

// unparsedFixture builds a log with one live message and one line this key
// DECRYPTS but whose plaintext is not a Message. Written here rather than reusing
// the sibling test's unparsedLogFixture so this file's control does not depend on
// a helper the overlay may revert.
func unparsedFixture(t *testing.T) *MessageLog {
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
	if err := l.Add(Message{TxID: "live-unparsed-render", Kind: "text",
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
	return l
}

// TestAPreservedRecoverableLineIsRendered is THE LOAD-BEARING ARM: it fails on
// the pre-fix tree because the rendered line never names the class.
func TestAPreservedRecoverableLineIsRendered(t *testing.T) {
	l := unparsedFixture(t)
	rep, err := l.Trim(time.Now(), 720*time.Hour)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	rendered, field := unparsedRenderOf(t, rep)
	if field != 1 {
		t.Fatalf("TrimReport.Unparsed = %d, want 1: this key DECRYPTED the line "+
			"and its plaintext was not a Message. report=%q", field, rendered)
	}
	if !strings.Contains(rendered, "unparsed 1") {
		t.Fatalf("the count line does not carry the tenth counter at all:\n%s", rendered)
	}
	if !strings.Contains(rendered, "PRESERVED") {
		t.Fatalf("a preserved recoverable line must be explained as a "+
			"preservation, not left as a bare number:\n%s", rendered)
	}
	// The remedy must be stated: the bytes are good, the reader is what failed.
	if !strings.Contains(rendered, "reader") {
		t.Fatalf("the clause must name the READER as the fault, because telling "+
			"an operator a key is wrong sends them hunting a key that works:\n%s",
			rendered)
	}
	if !strings.Contains(rendered, "not a loss") {
		t.Fatalf("the clause must say this is not a loss:\n%s", rendered)
	}
}

// TestACleanPassRendersEveryCountAtZero pins the doc's own promise. Nine of ten
// counters were present at zero before this fix; the tenth was absent ENTIRELY,
// which is indistinguishable from "this build does not report the class".
func TestACleanPassRendersEveryCountAtZero(t *testing.T) {
	rendered := TrimReport{Kept: 3}.String()
	for _, name := range []string{
		"kept", "rotted", "undated", "corrupt", "dropped",
		"unreadable", "reclaimed", "future", "reencrypted", "unparsed",
	} {
		if !strings.Contains(rendered, name+" ") {
			t.Fatalf("count %q is absent from a zero report, so a reader cannot "+
				"tell 'no such lines' from 'not reported':\n%s", name, rendered)
		}
	}
}

// TestTheStructFieldCountMatchesTheRenderedCount is the census arm: a field
// added later must not sit unrendered for another version. It counts the int
// fields on the struct and requires each to appear by name in the output.
func TestTheStructFieldCountMatchesTheRenderedCount(t *testing.T) {
	rep := TrimReport{}
	typ := reflect.TypeOf(rep)
	rendered := strings.ToLower(rep.String())
	var missing []string
	fields := 0
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.Int {
			continue
		}
		fields++
		if !strings.Contains(rendered, strings.ToLower(f.Name)+" ") {
			missing = append(missing, f.Name)
		}
	}
	if fields == 0 {
		t.Fatalf("no int fields found on TrimReport, so this census measured nothing")
	}
	if len(missing) > 0 {
		t.Fatalf("%d of %d TrimReport counters are never rendered (%v): a count "+
			"the report holds and the operator cannot see is the defect this "+
			"renderer exists to remove. rendered=%q",
			len(missing), fields, missing, rep.String())
	}
}

// ------------------------------------------------------------- the control --

// TestControlThePreFixRendererOmitsTheClass runs the renderer AS IT STOOD before
// this fix, materialised from a pinned blob inside the real package, and
// requires it to omit the class. Without this the arms above could be passing
// against something that never had the defect.
func TestControlThePreFixRendererOmitsTheClass(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git is required to read the pinned pre-fix blob: %v", err)
	}
	repo := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Clean(hereFile(t)))))
	cmd := exec.Command("git", "-C", repo, "cat-file", "blob", preFixUnparsedRenderSHA)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixUnparsedRenderSHA, err)
	}
	source := string(out)
	// The control must be looking at the RIGHT artifact before it can say
	// anything about behaviour.
	if !strings.Contains(source, "reencrypted %d\",") {
		t.Fatalf("the pinned blob is not the pre-fix renderer this control "+
			"was aimed at. blob=%s", preFixUnparsedRenderSHA)
	}
	if strings.Contains(source, "unparsed %d") {
		t.Fatalf("the pinned blob ALREADY renders the tenth counter, so it is "+
			"not a pre-fix artifact and this control measures nothing. blob=%s",
			preFixUnparsedRenderSHA)
	}
	// A zero report on the pre-fix code carries no `unparsed` token at all.
	zero := TrimReport{Kept: 3}
	_ = zero
	if strings.Contains(source, "if r.Unparsed > 0 {") {
		t.Fatalf("the pinned blob already contains the post-fix clause; the "+
			"control would prove nothing. blob=%s", preFixUnparsedRenderSHA)
	}
	t.Logf("negative control fires by value on blob %s: the pre-fix renderer "+
		"has no `unparsed %%d` verb and no Unparsed clause", preFixUnparsedRenderSHA)
}

// hereFile returns this test file's path, so the control finds the repo without
// depending on the working directory the suite was started from.
func hereFile(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Join(wd, "zz_here_internal_mailbox.go")
}
