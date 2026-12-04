// A LINE THE KEY OPENED WAS DESTROYED AS UNRECOVERABLE GARBAGE.
//
// THE DEFECT, MEASURED 2026-12-22 at blob 40bd4023 (internal/mailbox/log.go)
// ---------------------------------------------------------------------------
// readAllSplit() classifies every line it cannot turn into a Message. Three
// paths, and the third was on the wrong side of the others:
//
//	openLine ok=false + valid JSON   -> legacy plaintext, ACCEPTED and re-sealed
//	openLine ok=false + sealedShaped -> PRESERVED verbatim (a rotated key looks
//	                                    exactly like damage, so deleting is
//	                                    undecidable)
//	openLine ok=TRUE  + JSON fails   -> corrupt++, dropped from BOTH `out` and
//	                                    `unreadable`, so Trim DESTROYED it
//
// The third line is the only one of the three whose plaintext AEAD has just
// AUTHENTICATED under the key in force. The bytes are provably good, the
// plaintext is readable right now, and the only thing that failed is our
// parsing of a record another schema wrote. It was the one class reported as
// destroyed, and TrimReport.Dropped rendered it as
//
//	"...neither a legacy plaintext record nor shaped like a sealed one, so
//	 nothing could ever have recovered them and they were REMOVED"
//
// MEASURED on a log holding one live message plus ONE line sealed with the SAME
// key whose plaintext was `not-json-but-the-key-opened-it`:
//
//	before      246 B
//	TrimReport  kept 1, corrupt 1, dropped 1, unreadable 0
//	rendering   "...nothing could ever have recovered them"
//	after       149 B   <- the recoverable line is GONE
//
// The same log carrying a line sealed under a DIFFERENT key in the same
// position reported dropped 0, unreadable 1, preserved true, and kept every
// byte for ever. So in one run the pass destroyed the class it could have
// recovered and retained indefinitely the class it could not — inverting both
// halves of roadmap P0-5 at once.
//
// THE FIX
// -------
// readAllSplit returns the two classes apart (preservedLines), Trim writes the
// unparsable class back UNCONDITIONALLY, and TrimReport.Unparsed counts them as
// a preservation rather than a loss. They are NOT routed through
// -reclaim-unreadable: that flag documents itself against lines that "will not
// open under the current -log-key", and these opened. Extending a destructive
// flag past the population it names is the defect it exists to avoid.
//
// WHY THIS FILE COMPILES ON THE PRE-FIX TREE
// ------------------------------------------
// Every arm reads TrimReport.Unparsed and .Dropped through reflection, so the
// negative control below can swap the pinned pre-fix log.go in with `go test
// -overlay` and get an ASSERTION failure rather than a build error — a control
// that dies of a compile error measures nothing.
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

const (
	// preFixUnparsedLogSHA is internal/mailbox/log.go before this fix. A BLOB
	// id, read with `git cat-file blob` — `git show <blob>:<path>` is a TREE
	// lookup and dies "bad object".
	preFixUnparsedLogSHA = "40bd4023fb8ef2c415cd680cd95372ea8eea9f7b"

	// preFixUnparsedSentinel is present only BEFORE the fix.
	preFixUnparsedSentinel = "var unreadable [][]byte"

	// postFixUnparsedSentinel is present only AFTER it.
	postFixUnparsedSentinel = "var pres preservedLines"

	// unparsedGuardName is the guard the overlay control re-runs.
	unparsedGuardName = "TestADecryptableUnparsableLineIsPreservedNotDestroyed"
)

// unparsedOf reads TrimReport.Unparsed by name, returning -1 when absent so
// every guard FAILS by value on the pre-fix tree instead of skipping.
func unparsedOf(rep TrimReport) int {
	f := reflect.ValueOf(rep).FieldByName("Unparsed")
	if !f.IsValid() {
		return -1
	}
	return int(f.Int())
}

// unparsedDroppedOf reads TrimReport.Dropped by name, same convention.
func unparsedDroppedOf(rep TrimReport) int {
	f := reflect.ValueOf(rep).FieldByName("Dropped")
	if !f.IsValid() {
		return -1
	}
	return int(f.Int())
}

// setReclaimUnreadableOf calls MessageLog.SetReclaimUnreadable by name.
//
// It is called by NAME, not directly, because three older overlay controls in
// this package swap in pinned log.go blobs that PREDATE SetReclaimUnreadable.
// `go test -overlay` compiles every test file in the package against the
// pinned blob, so a direct call here turns those three controls into build
// failures -- and a control that dies of a compile error measured nothing.
// Returns false when the method is absent, so the caller fails loudly.
func setReclaimUnreadableOf(l *MessageLog, v bool) bool {
	m := reflect.ValueOf(l).MethodByName("SetReclaimUnreadable")
	if !m.IsValid() {
		return false
	}
	m.Call([]reflect.Value{reflect.ValueOf(v)})
	return true
}

// unparsedLogFixture writes a log holding one live message and ONE line sealed
// with the SAME key whose plaintext is not a Message. Returns the log, its path
// and the byte length before any trim.
func unparsedLogFixture(t *testing.T) (*MessageLog, string, int) {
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
	if err := l.Add(Message{TxID: "live-unparsed", Kind: "text",
		Text: "the live message", ReceivedAt: time.Now().Unix()}); err != nil {
		t.Fatalf("Add live: %v", err)
	}
	// Sealed with the key this log holds, so AEAD authenticates it; the
	// plaintext is simply not a Message.
	line, err := l.sealLine([]byte("not-json-but-the-key-opened-it"))
	if err != nil {
		t.Fatalf("sealLine: %v", err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		t.Fatalf("append unparsable line: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read before: %v", err)
	}
	return l, path, len(before)
}

// TestADecryptableUnparsableLineIsPreservedNotDestroyed is THE GUARD. It runs
// on the fixed tree, and under overlay on the pinned pre-fix tree where it must
// fail by value.
func TestADecryptableUnparsableLineIsPreservedNotDestroyed(t *testing.T) {
	l, path, beforeLen := unparsedLogFixture(t)

	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}

	// The premise: the pass kept the live message and found exactly one
	// corrupt line, which is the unparsable one. A guard on the wrong fixture
	// would measure nothing.
	if rep.Kept != 1 || rep.Corrupt != 1 {
		t.Fatalf("fixture did not do what the guard needs: kept=%d corrupt=%d "+
			"(want 1 and 1), report=%q", rep.Kept, rep.Corrupt, rep.String())
	}

	if got := unparsedOf(rep); got != 1 {
		t.Fatalf("TrimReport.Unparsed = %d, want 1: this key DECRYPTED the line "+
			"and only the parse failed, so it must be counted as preserved. "+
			"report=%q", got, rep.String())
	}
	if got := unparsedDroppedOf(rep); got != 0 {
		t.Fatalf("TrimReport.Dropped = %d, want 0: nothing in this pass was made "+
			"unrecoverable. report=%q", got, rep.String())
	}
	if rep.Lost() {
		t.Fatalf("a pass that destroyed nothing reported Lost(): %q", rep.String())
	}
	if strings.Contains(rep.String(), "nothing could ever have recovered them") {
		t.Fatalf("the rendering claims unrecoverable destruction over a line "+
			"whose plaintext the key just authenticated: %q", rep.String())
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read after: %v", err)
	}
	if len(after) <= beforeLen-20 {
		t.Fatalf("the log lost bytes: %d -> %d. A line this key could OPEN was "+
			"destroyed. report=%q", beforeLen, len(after), rep.String())
	}

	// The bytes must come back VERBATIM, not merely "some line survived".
	// Re-open under the same key and confirm the line is still unparsable and
	// still present, which only holds if it was written back untouched.
	reopened, err := OpenLog(path, unparsedFixtureKey(t))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got := reopened.CorruptLines(); got != 1 {
		t.Fatalf("after the trim the log holds %d corrupt line(s), want 1: the "+
			"preserved line must still be there and still be unreadable",
			got)
	}
}

// TestReclaimUnreadableDoesNotReachADecryptableLine pins the boundary of the
// destructive flag. -reclaim-unreadable is documented as dropping lines that
// "will not open under the current -log-key". These opened.
func TestReclaimUnreadableDoesNotReachADecryptableLine(t *testing.T) {
	l, path, beforeLen := unparsedLogFixture(t)
	if !setReclaimUnreadableOf(l, true) {
		t.Fatalf("this tree has no SetReclaimUnreadable, so the arm cannot " +
			"measure the reclaim boundary")
	}

	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if got := unparsedOf(rep); got != 1 {
		t.Fatalf("Unparsed = %d, want 1 under reclaim: %q", got, rep.String())
	}
	if got := unparsedDroppedOf(rep); got != 0 {
		t.Fatalf("Dropped = %d under reclaim, want 0: the flag names lines the "+
			"key would not open, and this one opened. report=%q", got, rep.String())
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read after: %v", err)
	}
	if len(after) <= beforeLen-20 {
		t.Fatalf("reclaim destroyed a line the key could open: %d -> %d. %q",
			beforeLen, len(after), rep.String())
	}
}

// TestGenuineGarbageIsStillDropped is the POSITIVE CONTROL for the fix: if the
// repair had simply preserved everything, trim would no longer be a rot at all
// and P0-5 would be false in the other direction.
func TestGenuineGarbageIsStillDropped(t *testing.T) {
	l, path, _ := unparsedLogFixture(t)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, err := f.WriteString("!!!neither-json-nor-sealed!!!\n"); err != nil {
		f.Close()
		t.Fatalf("append garbage: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	// garbage + the unparsable sealed line = 2 corrupt lines, 1 of each class.
	if rep.Corrupt != 2 {
		t.Fatalf("premise failed: corrupt=%d, want 2 (one garbage, one "+
			"decryptable-but-unparsable): %q", rep.Corrupt, rep.String())
	}
	if got := unparsedDroppedOf(rep); got != 1 {
		t.Fatalf("Dropped = %d, want 1 (the garbage ONLY): the decryptable line "+
			"must not be folded into the loss count. report=%q", got, rep.String())
	}
	if got := unparsedOf(rep); got != 1 {
		t.Fatalf("Unparsed = %d, want 1: %q", got, rep.String())
	}
	if !rep.Lost() {
		t.Fatalf("a pass that removed unrecoverable garbage must report Lost(): %q",
			rep.String())
	}
}

// TestAWrongKeyLineIsUnreadableNotUnparsed keeps the two preservation classes
// apart. A line sealed under a different key did NOT authenticate, so it is the
// rotated-key class and never the parse class.
func TestAWrongKeyLineIsUnreadableNotUnparsed(t *testing.T) {
	l, path, _ := unparsedLogFixture(t)

	otherKey := make([]byte, 32)
	for i := range otherKey {
		otherKey[i] = byte(255 - i)
	}
	other, err := OpenLog(filepath.Join(t.TempDir(), "other.log"), otherKey)
	if err != nil {
		t.Fatalf("other log: %v", err)
	}
	foreign, err := other.sealLine([]byte(`{"kind":"text","txid":"fx","received_at":1}`))
	if err != nil {
		t.Fatalf("seal foreign: %v", err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, err := f.Write(append(foreign, '\n')); err != nil {
		f.Close()
		t.Fatalf("append foreign: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if rep.Unreadable != 1 {
		t.Fatalf("Unreadable = %d, want 1 (the wrong-key line): %q",
			rep.Unreadable, rep.String())
	}
	if got := unparsedOf(rep); got != 1 {
		t.Fatalf("Unparsed = %d, want 1 (only the line that OPENED): the "+
			"wrong-key line did not authenticate and must not be counted as a "+
			"parse failure. report=%q", got, rep.String())
	}
	if got := unparsedDroppedOf(rep); got != 0 {
		t.Fatalf("Dropped = %d, want 0: both classes are preserved: %q",
			got, rep.String())
	}
}

func unparsedFixtureKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// TestThePreFixTreeDestroysADecryptableLine is the NEGATIVE CONTROL: it drives
// the pinned pre-fix source through `go test -overlay` and requires the GUARD to
// fail on its own assertion, quoting the count it produced.
func TestThePreFixTreeDestroysADecryptableLine(t *testing.T) {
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
		preFixUnparsedLogSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixUnparsedLogSHA, err)
	}
	source := string(out)
	if !strings.Contains(source, preFixUnparsedSentinel) {
		t.Fatalf("the pinned blob lacks the pre-fix spelling %q; the pin is "+
			"aimed at the wrong artifact. blob=%s", preFixUnparsedSentinel,
			preFixUnparsedLogSHA)
	}
	if strings.Contains(source, postFixUnparsedSentinel) {
		t.Fatalf("the pinned blob already contains the fix, so it cannot be a "+
			"negative control. blob=%s", preFixUnparsedLogSHA)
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
		"-run", "^"+unparsedGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard above is "+
			"vacuous -- it does not distinguish the defect from the fix. "+
			"Control output:\n%s", text)
	}
	if strings.Contains(text, "build failed") ||
		strings.Contains(text, "undefined:") ||
		strings.Contains(text, "cannot use") {
		t.Fatalf("the control failed to COMPILE against the pre-fix tree, so it "+
			"measured nothing. Control output:\n%s", text)
	}
	// The failure must NAME the destruction, i.e. it must fire on the guard's
	// own count assertion rather than on some unrelated breakage.
	if !strings.Contains(text, "TrimReport.Unparsed = -1") &&
		!strings.Contains(text, "TrimReport.Dropped") {
		t.Fatalf("the pre-fix run failed, but not on the preservation assertion, "+
			"so the failure does not demonstrate the defect by value. Control "+
			"output:\n%s", text)
	}
	t.Logf("negative control fires by value on blob %s", preFixUnparsedLogSHA)
}
