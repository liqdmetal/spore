// THE CORRUPT COUNT WAS ONE NUMBER FOR THREE POPULATIONS WITH OPPOSITE REMEDIES.
//
// THE DEFECT, MEASURED 2026-12-10 on DESKTOP-V52NF2O
// --------------------------------------------------
// `MessageLog.corrupt` is computed on every full read and published through
// `CorruptLines` / `Mailbox.CorruptLogLines`, which is what `spore mailbox list`
// and the daemon both print. It SUMS three populations that a read can hit:
//
//	(a) neither base64 nor JSON       -> nothing can ever recover those bytes.
//	                                     A trim REMOVES them. A LOSS.
//	(b) sealed-shaped, will not open  -> the KEY is wrong or rotated. Trim
//	                                     PRESERVES the bytes so that key still
//	                                     works later. NOT a loss.
//	(c) the key OPENED it and the plaintext is not a Message
//	                                  -> the READER is wrong. The plaintext is
//	                                     available at that instant. Trim
//	                                     preserves it verbatim. NOT a loss.
//
// Measured on one log holding all three plus one live message, reopened under
// the right key:
//
//	All()             -> 1 message
//	CorruptLines()    -> 3          <- one number, three remedies
//	TrimReport        -> dropped 1, unreadable 1, unparsed 1
//
// So the TRIM path had already learned to separate them (that was the previous
// commit on this lane), and the READ path -- the surface an operator actually
// consults -- had not. An operator told "3 log line(s) could not be decrypted
// or parsed" cannot tell whether to hunt for a rotated key, report a reader bug
// while the bytes are still recoverable, or accept that three lines are gone.
//
// WHAT IS CLAIMED, AND WHAT IS NOT
// --------------------------------
// The corruption is not repaired here and nothing newly decrypts. The claim is
// only that the three classes are NAMED apart, each with the one remedy that
// applies to it, so the total stops being a riddle. `CorruptLines` keeps its
// exact pre-existing value and meaning, so every consumer and pin that reads it
// is untouched.
//
// WHY REFLECTION
// --------------
// The negative control runs the same guards against a log.go BLOB that predates
// this change, where `CorruptBreakdown` does not exist. Reading the method
// through reflection means this file COMPILES on both trees, so the control
// fails by VALUE (the method is absent) rather than by build error. A control
// that dies of a compile error has measured nothing -- a trap this package has
// already sprung three times.
package mailbox

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// preFixBreakdownBlob is internal/mailbox/log.go before this change, pinned as a
// literal BLOB sha. Never a revision expression: `HEAD~1:path` drifts with every
// later commit, and the control must measure the same bytes for ever.
const preFixBreakdownBlob = "f1e1cdba221d202350509a37ef80bc16dc0cbd80"

// fixedBreakdownMarker names the symbol that exists only AFTER this fix.
const fixedBreakdownMarker = "CorruptBreakdown"

// breakdownOf reads the split through reflection so this file compiles against
// the pre-fix tree. A missing method answers all -1, which is what the control
// arm asserts on rather than a build failure.
func breakdownOf(log *MessageLog) (destroyed, unreadable, unparsed, total int) {
	m := reflect.ValueOf(log).MethodByName(fixedBreakdownMarker)
	if !m.IsValid() {
		return -1, -1, -1, -1
	}
	out := m.Call(nil)
	return int(out[0].Int()), int(out[1].Int()), int(out[2].Int()), int(out[3].Int())
}

// sealUnder produces a base64 line sealed under the given key, in the shape
// sealLine writes (nonce(24) || XChaCha20 ct).
func sealUnder(t *testing.T, key, plain []byte) string {
	t.Helper()
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatalf("aead: %v", err)
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	return base64.StdEncoding.EncodeToString(a.Seal(nonce, nonce, plain, nil))
}

// threeClassFixture builds a log holding ONE live message and ONE line from each
// of the three corrupt populations, then reopens it under the right key -- the
// exact state a `mailbox list` sees.
func threeClassFixture(t *testing.T) *MessageLog {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 11)
	}
	otherKey := make([]byte, 32)
	for i := range otherKey {
		otherKey[i] = byte(i + 200)
	}

	l, err := OpenLog(path, key)
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	if err := l.Add(Message{TxID: "live-message", Kind: "text",
		Text: "the live message", ReceivedAt: time.Now().Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("append open: %v", err)
	}
	// (a) neither base64 nor JSON. The hyphen is not a base64 character, so this
	// is not even sealed-SHAPED: nothing can ever recover it.
	if _, err := f.WriteString("GARBAGE-NOT-BASE64\n"); err != nil {
		t.Fatalf("append a: %v", err)
	}
	// (b) sealed-shaped, sealed under a DIFFERENT key: the rotated-key class.
	if _, err := f.WriteString(sealUnder(t, otherKey, []byte(`{"TxID":"wrong-key"}`)) + "\n"); err != nil {
		t.Fatalf("append b: %v", err)
	}
	// (c) sealed under the RIGHT key, plaintext is not a Message: the reader
	// class. Recoverable at this instant.
	if _, err := f.WriteString(sealUnder(t, key, []byte("not-json-but-the-key-opened-it")) + "\n"); err != nil {
		t.Fatalf("append c: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened, err := OpenLog(path, key)
	if err != nil {
		t.Fatalf("reopen under the right key: %v", err)
	}
	return reopened
}

// -------------------------------------------------------------- the guards --

// TestTheThreeCorruptClassesAreSeparated is the pin. One number was answering
// three questions; this requires the answer to come apart.
func TestTheThreeCorruptClassesAreSeparated(t *testing.T) {
	log := threeClassFixture(t)
	all, err := log.All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("the fixture must leave exactly one readable message, got %d", len(all))
	}

	destroyed, unreadable, unparsed, total := breakdownOf(log)
	if destroyed < 0 {
		t.Fatalf("%s is absent from this tree, so the classes cannot be separated "+
			"at all and the total is a riddle", fixedBreakdownMarker)
	}
	if total != 3 {
		t.Fatalf("the total must still be the three corrupt lines, got %d", total)
	}
	if destroyed != 1 || unreadable != 1 || unparsed != 1 {
		t.Fatalf("the three populations were not separated: destroyed=%d "+
			"unreadable=%d unparsed=%d, want 1/1/1", destroyed, unreadable, unparsed)
	}
	// A split that does not reconcile is worse than the bare total, because it
	// looks authoritative.
	if destroyed+unreadable+unparsed != total {
		t.Fatalf("the split does not reconcile: %d+%d+%d != %d",
			destroyed, unreadable, unparsed, total)
	}
	// And the pre-existing accessor is untouched, so no consumer breaks.
	if got := log.CorruptLines(); got != 3 {
		t.Fatalf("CorruptLines changed meaning: got %d, want the unchanged 3", got)
	}
}

// TestTheSplitFollowsTheLog proves the three counts are measured, not constants
// that happen to be 1.
func TestTheSplitFollowsTheLog(t *testing.T) {
	log := threeClassFixture(t)
	before := log.CorruptLines()

	// Two more destroyed-class lines.
	f, err := os.OpenFile(log.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := f.WriteString("MORE-GARBAGE-#\nALSO-GARBAGE-#\n"); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := log.All(); err != nil {
		t.Fatalf("All: %v", err)
	}

	destroyed, unreadable, unparsed, total := breakdownOf(log)
	if destroyed < 0 {
		t.Fatalf("%s is absent; nothing to measure", fixedBreakdownMarker)
	}
	if destroyed != 3 || unreadable != 1 || unparsed != 1 {
		t.Fatalf("the destroyed count does not follow the log: %d/%d/%d, want 3/1/1",
			destroyed, unreadable, unparsed)
	}
	if total != before+2 {
		t.Fatalf("total did not track the two added lines: got %d, want %d", total, before+2)
	}
}

// TestATrimLeavesTheSplitReconciled is the arm for the second half of the
// defect: Trim gives `corrupt` its post-rewrite value, so the three classes must
// be recomputed with it or the accessor pair contradicts itself after any trim.
func TestATrimLeavesTheSplitReconciled(t *testing.T) {
	log := threeClassFixture(t)
	if _, err := log.Trim(time.Now(), 30*24*time.Hour); err != nil {
		t.Fatalf("Trim: %v", err)
	}

	destroyed, unreadable, unparsed, total := breakdownOf(log)
	if destroyed < 0 {
		t.Fatalf("%s is absent; nothing to measure", fixedBreakdownMarker)
	}
	// The destroyed line is not written back; the other two are preserved.
	if destroyed != 0 || unreadable != 1 || unparsed != 1 || total != 2 {
		t.Fatalf("after a default trim the split should be 0/1/1 of 2, got %d/%d/%d of %d",
			destroyed, unreadable, unparsed, total)
	}
	if destroyed+unreadable+unparsed != total {
		t.Fatalf("the split went stale behind the trim: %d+%d+%d != %d",
			destroyed, unreadable, unparsed, total)
	}
}

// setReclaimUnreadable arms the destructive flag through reflection for the
// same reason breakdownOf reads the split that way: this file is compiled
// alongside every OTHER overlay control in this package, and those revert
// log.go to blobs that predate `SetReclaimUnreadable`. Naming it directly made
// three unrelated by-value controls die of a build error -- a control that dies
// of a compile error has measured nothing, and the damage lands on tests this
// change has nothing to do with.
func setReclaimUnreadable(t *testing.T, log *MessageLog, on bool) {
	t.Helper()
	m := reflect.ValueOf(log).MethodByName("SetReclaimUnreadable")
	if !m.IsValid() {
		t.Skipf("SetReclaimUnreadable is absent from this tree, so the reclaim " +
			"arm cannot run here (the pre-fix overlay). Not a pass, not a failure.")
	}
	m.Call([]reflect.Value{reflect.ValueOf(on)})
}

// TestReclaimDropsOnlyTheUnreadableClass pins that the destructive flag names
// one population and is not extended past it.
func TestReclaimDropsOnlyTheUnreadableClass(t *testing.T) {
	log := threeClassFixture(t)
	setReclaimUnreadable(t, log, true) // skips on a pre-fix overlay
	if _, err := log.Trim(time.Now(), 30*24*time.Hour); err != nil {
		t.Fatalf("Trim: %v", err)
	}

	destroyed, unreadable, unparsed, total := breakdownOf(log)
	if destroyed < 0 {
		t.Fatalf("%s is absent; nothing to measure", fixedBreakdownMarker)
	}
	// reclaim removes the sealed-shaped class; the key-opened line is preserved
	// unconditionally and the destroyed line was never written back.
	if destroyed != 0 || unreadable != 0 || unparsed != 1 || total != 1 {
		t.Fatalf("reclaim should leave only the unparsed line: got %d/%d/%d of %d",
			destroyed, unreadable, unparsed, total)
	}
}

// TestACleanLogStatesZeroOfEveryClass keeps the split from inventing damage.
func TestACleanLogStatesZeroOfEveryClass(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	log, err := OpenLog(filepath.Join(dir, "messages.log"), key)
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	if err := log.Add(Message{TxID: "only-one", Kind: "text",
		Text: "clean", ReceivedAt: time.Now().Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}

	destroyed, unreadable, unparsed, total := breakdownOf(log)
	if destroyed < 0 {
		t.Fatalf("%s is absent; nothing to measure", fixedBreakdownMarker)
	}
	if destroyed != 0 || unreadable != 0 || unparsed != 0 || total != 0 {
		t.Fatalf("a clean log reported corrupt lines: %d/%d/%d of %d",
			destroyed, unreadable, unparsed, total)
	}
}

// --------------------------------------------------------------- the control --

// preFixBreakdownSource reads the pinned blob and refuses a pin aimed at the
// wrong artifact: it must carry the pre-fix spelling and must NOT already hold
// the symbol this change adds.
func preFixBreakdownSource(t *testing.T) string {
	t.Helper()
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "-p",
		preFixBreakdownBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixBreakdownBlob, err)
	}
	source := string(out)
	if strings.Contains(source, fixedBreakdownMarker) {
		t.Fatalf("the pinned blob already contains %q, so it cannot be a negative "+
			"control. blob=%s", fixedBreakdownMarker, preFixBreakdownBlob)
	}
	if !strings.Contains(source, "preservedLines") {
		t.Fatalf("the pinned blob is not this package's log.go; the pin is aimed at "+
			"the wrong artifact. blob=%s", preFixBreakdownBlob)
	}
	return source
}

// TestThePreFixTreeCannotSeparateTheClasses replays the pin against the pre-fix
// log.go blob through a go-test overlay and requires it to FAIL BY VALUE.
//
// This file compiles on BOTH trees because the split is read through reflection
// and nothing here names a symbol the overlay removes. So a failure is the guard
// firing on the missing method, never a build error -- a control that dies of a
// compile error has measured nothing, which this package has hit three times.
func TestThePreFixTreeCannotSeparateTheClasses(t *testing.T) {
	source := preFixBreakdownSource(t)
	root := repoRoot(t)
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
		"-run", "^TestTheThreeCorruptClassesAreSeparated$",
		"-overlay", overlayPath)
	cmd.Dir = root
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	if runErr == nil {
		t.Fatalf("the guard PASSED on the pre-fix tree, so it is vacuous -- it "+
			"does not distinguish one-number-for-three-classes from the split. "+
			"Control output:\n%s", text)
	}
	if strings.Contains(text, "build failed") ||
		strings.Contains(text, "undefined:") ||
		strings.Contains(text, "cannot use") {
		t.Fatalf("the control failed to COMPILE against the pre-fix tree, so it "+
			"measured nothing. Control output:\n%s", text)
	}
	if !strings.Contains(text, "cannot be separated") {
		t.Fatalf("the pre-fix run failed, but not on the split assertion, so the "+
			"failure does not demonstrate the defect by value. Control output:\n%s", text)
	}
	t.Logf("negative control fires by value on blob %s", preFixBreakdownBlob)
}
