package mailbox

// A trim that removes RECOVERABLE PLAINTEXT from the disk reported nothing.
//
// THE MEASUREMENT, BEFORE ANY CODE CHANGED
// ----------------------------------------
// A log written by a pre-encryption build holds plaintext JSON lines. readAll
// accepts them (migration), and Trim re-encrypts them. That rewrite is the one
// event in this file that changes what a user can recover: a text editor can
// read a plaintext line, and after the rewrite only the key can.
//
// Driving the real Trim over a 3-line plaintext log with rot disabled (ttl 0,
// the user's explicit opt-out, so nothing is supposed to be LOST):
//
//      messages.log   255 bytes -> 507 bytes
//      grep "plaintext secret"   matched before -> no match after
//      report         "kept 3, rotted 0, undated 0, corrupt 0, unreadable 0"
//      Lost()         false
//      Repaired()     false
//
// That rendering is BYTE-IDENTICAL to a pass over an already-sealed log that
// had no work to do. So the one pass that strips plaintext from the disk was
// the one pass neither daemon could state: trimAlertLine (cmd/spore) logs only
// when Lost() or Repaired() is true, and both were false.
//
// This is the exact shape TrimReport.Future was added to remove one version
// earlier -- a rewrite that reports as a clean pass -- recurring on the other
// rewrite this file performs.
//
// WHY THE GUARDS COMPILE ON BOTH TREES
// ------------------------------------
// A guard that names `rep.Reencrypted` cannot COMPILE against the pre-fix
// source, and a control that fails to build has failed by ABSENCE, which is not
// a measurement. Every arm here therefore reads only members that exist on both
// trees -- String(), Lost(), Repaired() -- and the one arm that asserts the new
// counter's VALUE reads it by reflection, so it is an assertion failure on the
// pre-fix tree rather than a compile error.
//
// The control applies the pinned pre-fix source through `go test -overlay`, so
// the repository is never written to.

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// : The tools/… blob is not what is pinned -- this is internal/mailbox/log.go as
// : it stood at HEAD 6b41756, before Reencrypted existed. A BLOB id, so it is
// : read with `git cat-file blob`: `git show <blob>:<path>` is a TREE lookup and
// : dies "bad object". PINNED, never HEAD: committing the fix moves HEAD onto the
// : fixed tree, which would leave the control asserting the defect's absence as
// : though it were its presence.
const legacyPrefixSHA = "a5dfec6a0b5c638d225c513f585e64a169320915"

// : Shared with the control below, so the two cannot drift apart: the overlay
// : run names the same guards the fixed tree runs.
const legacyGuards = "TestLegacyPlaintextRewriteIsReported|" +
	"TestReencryptedCounterStatesTheLineCount"

// writePlaintextLog writes n pre-encryption JSON lines and returns (path, bytes).
func writePlaintextLog(t *testing.T, n int) (string, int) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	now := time.Now().Unix()
	var buf []byte
	for i := 0; i < n; i++ {
		line, err := json.Marshal(Message{
			Kind: "text", TxID: "legacy-" + string(rune('a'+i)),
			Text: "plaintext secret", ReceivedAt: now,
		})
		if err != nil {
			t.Fatalf("marshal legacy line: %v", err)
		}
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatalf("write plaintext log: %v", err)
	}
	return path, len(buf)
}

// TestLegacyPlaintextRewriteIsReported is THE GUARD: the pass must be stated as
// a rewrite, on the pass that performs it, in the one rendering both daemons
// share.
func TestLegacyPlaintextRewriteIsReported(t *testing.T) {
	path, before := writePlaintextLog(t, 3)
	// Read the pre-trim bytes HERE: after Trim the same path holds ciphertext, so
	// a premise check that re-read it later would be reading the output of the
	// thing it is qualifying.
	preTrim, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pre-trim log: %v", err)
	}

	l, err := OpenLog(path, sealedLogKey(t, 7))
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	// Rot disabled: the user opted out of dropping anything, so the ONLY thing
	// this pass can do is re-encrypt. Anything it reports must be that.
	rep, err := l.Trim(time.Now(), 0)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	// The premise, measured rather than assumed: the plaintext really did leave
	// the file. If this ever stops being true the guard below would be
	// asserting a clause about nothing.
	if !strings.Contains(string(preTrim), "plaintext secret") {
		t.Fatalf("premise failed: the fixture was not plaintext to begin with (%d bytes)",
			len(preTrim))
	}
	if strings.Contains(string(after), "plaintext secret") {
		t.Fatalf("premise failed: the plaintext is still on disk, so this pass "+
			"did not rewrite anything and the guard below measures nothing (%d -> %d bytes)",
			before, len(after))
	}

	if !rep.Repaired() {
		t.Fatalf("a pass that removed plaintext from the log reports Repaired()=false; "+
			"trimAlertLine logs only when Lost() or Repaired() is true, so this pass "+
			"was silent: %s", rep)
	}
	rendered := rep.String()
	if !strings.Contains(rendered, "reencrypted") {
		t.Fatalf("the trim line does not say the plaintext was re-encrypted, so an "+
			"operator reading it cannot tell this pass from one with no work to do: %q",
			rendered)
	}
	// It is a rewrite, NOT a loss: over-reporting here would be the same defect
	// facing the other way, accusing a pass of destroying mail it preserved.
	if rep.Lost() {
		t.Fatalf("a pass that preserved every message claims Lost()=true: %s", rep)
	}
	// ASSERT EACH COUNT, NOT ONE CONTIGUOUS PHRASE. This arm used to look for
	// the single string "rotted 0, undated 0, corrupt 0, unreadable 0", so any
	// count inserted into the line between two of them broke the assertion while
	// the property it guards -- every zero is stated -- still held. The property
	// is per-count, so the check is per-count.
	for _, zero := range []string{"kept 3", "rotted 0", "undated 0", "corrupt 0",
		"dropped 0", "unreadable 0", "reclaimed 0", "future 0"} {
		if !strings.Contains(rendered, zero) {
			t.Fatalf("the report no longer states %q, so a zero could read as "+
				"unmeasured: %q", zero, rendered)
		}
	}
}

// TestReencryptedCounterStatesTheLineCount pins the NUMBER, not just the clause.
// A sentence that says "reencrypted" with the wrong count is still a false
// receipt, and refusing a length-only guard is this tree's standing rule.
//
// Read by reflection so the arm COMPILES against the pre-fix source: there it
// finds no such field and fails as an assertion, which is what the control
// below needs.
func TestReencryptedCounterStatesTheLineCount(t *testing.T) {
	path, _ := writePlaintextLog(t, 3)
	l, err := OpenLog(path, sealedLogKey(t, 9))
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	rep, err := l.Trim(time.Now(), 0)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	field := reflect.ValueOf(rep).FieldByName("Reencrypted")
	if !field.IsValid() {
		t.Fatalf("TrimReport carries no Reencrypted count, so a caller cannot "+
			"state HOW MANY plaintext lines were rewritten: %s", rep)
	}
	if got := int(field.Int()); got != 3 {
		t.Fatalf("Reencrypted = %d, want 3 (the log held 3 plaintext lines): %s", got, rep)
	}
}

// TestAnAlreadySealedLogStaysSilent is a COUNTER-ARM and must pass on BOTH
// trees: the fix may not make every pass loud. A trim over a log this build
// wrote has nothing to re-encrypt, so it must stay silent -- that is the whole
// value of the original guard.
func TestAnAlreadySealedLogStaysSilent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	l, err := OpenLog(path, sealedLogKey(t, 11))
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	now := time.Now().Unix()
	if err := l.Add(Message{Kind: "text", TxID: "sealed-a", Text: "x", ReceivedAt: now}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if rep.Repaired() {
		t.Fatalf("a fully sealed, in-date log reported a repair, so the guard above "+
			"would pass on any pass at all: %s", rep)
	}
	if rep.Lost() {
		t.Fatalf("a fully sealed, in-date log reported a loss: %s", rep)
	}
	// ASSERT THE STATED COUNT, NOT THE ABSENCE OF A WORD. This arm used to
	// require that "reencrypted" never appear in the rendering, which held only
	// while the count line omitted zero counts. TrimReport.String now states
	// every count including zeros (which its own doc comment always promised), so
	// the word is always present and its absence could no longer mean anything.
	// "reencrypted 0" is the sharper claim: it distinguishes "nothing was
	// re-encrypted" from "the field was never rendered".
	//
	// IT READS THE RENDERING, NOT THE STRUCT FIELD, on purpose. This arm is one
	// of the guards re-run against the PINNED PRE-FIX source by
	// TestLegacyRewriteControlFailsOnThePrefixTree, which fails the control when
	// the arms do not compile there. `rep.Reencrypted` does not exist on the
	// pre-fix tree, so reaching for it made the control fail BY ABSENCE instead
	// of by value. String() exists on both trees, and it still fails by value on
	// the old one, because the old renderer never emitted an "reencrypted 0".
	if !strings.Contains(rep.String(), "reencrypted 0") {
		t.Fatalf("the rendering does not state reencrypted 0, so a reader cannot "+
			"tell zero from unmeasured, and a spurious re-encryption would be "+
			"indistinguishable from none: %q", rep.String())
	}
}

// TestRotationStillReportsALoss is the other counter-arm: adding a rewrite
// counter may not turn a genuinely destructive pass into a quiet one.
func TestRotationStillReportsALoss(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	l, err := OpenLog(path, sealedLogKey(t, 13))
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	old := time.Now().Add(-90 * 24 * time.Hour).Unix()
	if err := l.Add(Message{Kind: "text", TxID: "ancient", Text: "x", ReceivedAt: old}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if !rep.Lost() || rep.Rotted != 1 {
		t.Fatalf("a pass that aged out a 90-day-old message at a 30-day TTL reported "+
			"Lost()=%v Rotted=%d: %s", rep.Lost(), rep.Rotted, rep)
	}
}

// -- the load-bearing control: the pinned pre-fix source ---------------------

// TestLegacyRewriteControlFailsOnThePrefixTree runs the two guards against the
// REAL pre-fix source through `go test -overlay`, so the repository is never
// written to. They must fail there BY VALUE; if either passes, neither measures
// the defect it names.
func TestLegacyRewriteControlFailsOnThePrefixTree(t *testing.T) {
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	src, err := exec.Command("git", "cat-file", "blob", legacyPrefixSHA).Output()
	if err != nil {
		t.Fatalf("read pre-fix blob %s: %v -- a pin that cannot be loaded bounds "+
			"nothing, and this control must not degrade into a skip",
			legacyPrefixSHA[:12], err)
	}
	if bytes.Contains(src, []byte("Reencrypted")) {
		t.Fatalf("blob %s already carries the Reencrypted counter, so it is not the "+
			"pre-fix tree and this control measures the fixed code twice",
			legacyPrefixSHA[:12])
	}
	if !bytes.Contains(src, []byte("func (r TrimReport) Repaired() bool { return r.Future > 0 }")) {
		t.Fatalf("blob %s does not carry the pre-fix one-line Repaired() this fix "+
			"replaces, so it is the wrong source and the guards would fail for a "+
			"reason unrelated to the defect", legacyPrefixSHA[:12])
	}

	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("module root: %v", err)
	}
	// Built from moduleRoot, not from the test's own directory: a relative join
	// here resolved to <pkg>/internal/mailbox/log.go, so the overlay named a file
	// that does not exist and go test failed to build.
	target := filepath.Join(moduleRoot, "internal", "mailbox", "log.go")
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("the overlay target %s does not exist: %v", target, err)
	}

	dir := t.TempDir()
	prefix := filepath.Join(dir, "log_prefix.go")
	if err := os.WriteFile(prefix, src, 0o644); err != nil {
		t.Fatalf("write pre-fix source: %v", err)
	}
	// The sibling control added 2026-12-07 names TrimReport.Reencrypted and
	// TrimReport.Repaired, neither of which exists at legacyPrefixSHA. Stubbed
	// rather than included, so the pre-fix package still COMPILES and this
	// control keeps failing by VALUE rather than by absence.
	stub := filepath.Join(dir, "stub_test.go")
	if err := os.WriteFile(stub, []byte("package mailbox\n"), 0o644); err != nil {
		t.Fatalf("write stub: %v", err)
	}
	overlayPath := filepath.Join(dir, "overlay.json")
	overlay, err := json.Marshal(map[string]any{
		"Replace": map[string]string{
			target: prefix,
			filepath.Join(filepath.Dir(target), "destroyed_plaintext_is_not_reported_sealed_test.go"): stub,
		},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	if err := os.WriteFile(overlayPath, overlay, 0o644); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/mailbox/",
		"-run", legacyGuards, "-count=1", "-overlay", overlayPath)
	cmd.Dir = moduleRoot
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("the guards PASSED against the pre-fix source at %s, so neither "+
			"measures the defect it names.\noutput:\n%s",
			legacyPrefixSHA[:12], tailOf(out, 40))
	}
	// A control that fails to BUILD has failed by absence, not by value.
	if bytes.Contains(out, []byte("build failed")) ||
		bytes.Contains(out, []byte("cannot find package")) ||
		bytes.Contains(out, []byte("undefined:")) ||
		bytes.Contains(out, []byte("too many errors")) {
		t.Fatalf("the pre-fix arm did not COMPILE, so it failed by absence rather "+
			"than by value -- the arms must read only members present on both trees:\n%s",
			tailOf(out, 40))
	}
	if !bytes.Contains(out, []byte("--- FAIL")) {
		t.Fatalf("the pre-fix arm failed without an assertion failing (a timeout, a "+
			"panic or a harness error is not a measurement):\n%s", tailOf(out, 40))
	}
	// Both guards must fail, not one: a single failure would let the other arm
	// sit vacuous on the tree it is supposed to bound.
	for _, name := range []string{"TestLegacyPlaintextRewriteIsReported",
		"TestReencryptedCounterStatesTheLineCount"} {
		if !bytes.Contains(out, []byte("--- FAIL: "+name)) {
			t.Fatalf("%s did not fail against the pre-fix source, so that arm does "+
				"not bound the defect it names:\n%s", name, tailOf(out, 40))
		}
	}
	t.Logf("guards caught the pre-fix source (exit %v):\n%s", runErr, tailOf(out, 20))
}

func tailOf(b []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
