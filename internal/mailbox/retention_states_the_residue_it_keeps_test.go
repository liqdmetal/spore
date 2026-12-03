package mailbox

// The retention announcement declared a NO-OP for a setting whose passes still
// rewrite the file.
//
// THE DEFECT, MEASURED 2026-12-14 at d334c82
// ------------------------------------------
// `Trim`'s docstring said that with ttl <= 0 "nothing is dropped or counted",
// and `RetentionText` -- the ONE surface both daemons print the policy from --
// said "nothing in the message log ever rots and the log grows without bound"
// for ttl 0 and for any negative ttl.
//
// Driving the REAL Trim at ttl 0, 0s and -1h over a log holding one live sealed
// message, one garbage line and one legacy plaintext line, three times over:
//
//      TrimReport   kept 2, corrupt 1, dropped 1, reencrypted 1
//      Lost()       true
//      bytes        277 -> 318
//      garbage line present before/after   true -> false
//      plaintext present before/after      true -> false
//
// So a pass at the documented opt-out setting DESTROYED an unrecoverable line
// and stripped recoverable plaintext from disk, reported both correctly, and
// the surface announcing the policy told the operator nothing ever happens.
//
// WHAT IS AND IS NOT THE BUG. Dropping a garbage line is right: nothing could
// ever have recovered it, which is what makes it garbage. Re-sealing plaintext
// is the migration the compost model wants. Only the AGE loop is gated on
// ttl > 0, and it should be -- the user did ask for no age expiry. What is not
// right is an announcement that lets an operator read "zero-length window" or
// "nothing happens" into a setting whose passes still rewrite the file. Two
// clauses were false in the same direction: the roadmap P0-5 surface said the
// policy was off, and the residue it was off *for* was unstated.
//
// WHY THIS IS THE PIN AND NOT A WORDING TEST. The announcement is only wrong if
// the residue is real, so the arms below MEASURE the residue on the same run
// that reads the text. If a future change ever makes a ttl-0 trim a genuine
// no-op, the premise arms fail and this file stops demanding a clause about
// nothing -- which is the difference between a guard and a docstring.
//
// THE CONTROL APPLIES THE PINNED PRE-FIX SOURCE THROUGH `go test -overlay`, so
// the repository is never written to and the pre-fix text is never pasted into
// a fixture.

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

// TrimReport.Dropped and .Reencrypted are read BY NAME, never by field access.
//
// A direct `rep.Dropped` in this file does not merely fail on an older tree --
// it stops the whole package COMPILING against the pre-fix log.go blobs that
// two PRE-EXISTING controls apply through `go test -overlay`. MEASURED
// 2026-12-14: with direct field access this file broke
// TestThePreFixTreeCallsADestroyedPlaintextLineSealed and
// TestThePreFixTreeRetainsTheFutureRecordByValue with
//
//	rep.Dropped undefined (type TrimReport has no field or method Dropped)
//
// so two controls that had been biting correctly for a week were converted into
// build failures -- a control that dies of a compile error measures nothing, and
// the damage was done by a test file, not by the code under test. This is the
// same convention a_preserved_line_is_not_a_recorded_loss_test.go already uses
// for the same reason; the helpers carry a prefix here so the two cannot
// collide.
func retentionDroppedOf(rep TrimReport) int {
	f := reflect.ValueOf(rep).FieldByName("Dropped")
	if !f.IsValid() {
		return -1
	}
	return int(f.Int())
}

func retentionReencryptedOf(rep TrimReport) int {
	f := reflect.ValueOf(rep).FieldByName("Reencrypted")
	if !f.IsValid() {
		return -1
	}
	return int(f.Int())
}

// retentionPrefixSHA is internal/mailbox/retention.go as it stood BEFORE this
// fix. PINNED, never HEAD: committing the fix moves HEAD onto the fixed tree,
// which would leave the control asserting the defect's absence as though it
// were its presence.
const retentionPrefixSHA = "d334c82fde3fe6903936d53ecee65f67d6e18d63"

// retentionGuards are the arms the control demands must FAIL on the pre-fix
// text. Named once so the overlay run and the fixed run cannot drift apart.
const retentionGuards = "TestDisabledRetentionNamesTheResidueItStillPerforms|" +
	"TestDisabledRetentionIsNamedForAgeNotForEverything|" +
	"TestNegativeRetentionNamesTheResidueToo"

// trimFixtureAt runs one real Trim at `ttl` over a log holding a live sealed
// message, a garbage line and a legacy plaintext line, and returns the report
// plus the file before and after.
//
// Every arm that reads the announcement calls this first, because the clause
// being demanded is only honest if this pass really does what it says.
func trimFixtureAt(t *testing.T, ttl time.Duration) (TrimReport, string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	now := time.Now()

	m, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	m.logTTL = ttl
	if err := m.log.Add(msg("fresh-tx", "recent", now.Unix())); err != nil {
		t.Fatalf("Add: %v", err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	// A line that is neither base64-shaped nor JSON: nothing can recover it.
	if _, err := f.WriteString("this is not json and has no sealed shape\n"); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	// A pre-encryption plaintext record: recoverable by a text editor today.
	legacy, err := json.Marshal(msg("legacy-1", "plaintext secret", now.Unix()))
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	if _, err := f.Write(append(legacy, '\n')); err != nil {
		t.Fatalf("write legacy: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close log: %v", err)
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pre-trim: %v", err)
	}
	rep, err := m.TrimLog(now)
	if err != nil {
		t.Fatalf("TrimLog: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read post-trim: %v", err)
	}
	return rep, string(before), string(after)
}

// ---------------------------------------------------------------- premise ---
// The residue the announcement must name, measured rather than assumed. If any
// of these stops holding, the clause demanded below describes nothing.

func TestPremiseATTLZeroTrimStillDestroysAnUnrecoverableLine(t *testing.T) {
	rep, before, after := trimFixtureAt(t, 0)
	if !strings.Contains(before, "this is not json") {
		t.Fatalf("premise failed: the garbage line was not on disk to begin with")
	}
	if strings.Contains(after, "this is not json") {
		t.Fatalf("the garbage line survived a ttl-0 trim, so the removal clause "+
			"is now about nothing -- %s", rep)
	}
	if got := retentionDroppedOf(rep); got != 1 {
		t.Fatalf("Dropped = %d on a ttl-0 pass that removed one unrecoverable "+
			"line; the report must state it: %s", got, rep)
	}
	if !rep.Lost() {
		t.Fatalf("Lost() = false on a pass that destroyed a line: %s", rep)
	}
}

func TestPremiseATTLZeroTrimStillSealsLegacyPlaintext(t *testing.T) {
	rep, before, after := trimFixtureAt(t, 0)
	if !strings.Contains(before, "plaintext secret") {
		t.Fatalf("premise failed: the fixture held no plaintext to re-seal")
	}
	if strings.Contains(after, "plaintext secret") {
		t.Fatalf("the plaintext survived a ttl-0 trim, so the sealing clause is "+
			"now about nothing -- %s", rep)
	}
	if got := retentionReencryptedOf(rep); got != 1 {
		t.Fatalf("Reencrypted = %d on a ttl-0 pass that sealed one plaintext "+
			"line: %s", got, rep)
	}
}

func TestPremiseATTLZeroTrimDropsNothingForAge(t *testing.T) {
	// The half of the announcement that was ALREADY true, and must stay true:
	// the user opted out of age expiry, so no message may rot.
	//
	// The surviving messages are SEALED by this pass, so their txids are not
	// greppable in the file any more -- asserting on plaintext here was this
	// arm's own first bug. What proves the live message survived is the count:
	// 2 kept = the live message plus the re-sealed legacy one, with the garbage
	// line being the only thing removed.
	rep, _, after := trimFixtureAt(t, 0)
	if rep.Rotted != 0 || rep.Undated != 0 {
		t.Fatalf("a ttl-0 pass dropped %d rotted / %d undated message(s); the "+
			"opt-out is not being honoured: %s", rep.Rotted, rep.Undated, rep)
	}
	if rep.Kept != 2 {
		t.Fatalf("Kept = %d under ttl 0, want 2 (the live message and the "+
			"re-sealed legacy one); a ttl-0 pass removed a message for age: %s",
			rep.Kept, rep)
	}
	if strings.Contains(after, "plaintext secret") {
		t.Fatalf("the legacy plaintext was not sealed under ttl 0")
	}
}

// ------------------------------------------------------------------ guards ---

// TestDisabledRetentionNamesTheResidueItStillPerforms is THE GUARD: the text
// both daemons print must state what a pass at this setting still does.
func TestDisabledRetentionNamesTheResidueItStillPerforms(t *testing.T) {
	// Measure first, so the clause is demanded of a real pass and not of a
	// memory of one.
	rep, _, _ := trimFixtureAt(t, 0)
	dropped, sealed := retentionDroppedOf(rep), retentionReencryptedOf(rep)
	if dropped == 0 || sealed == 0 {
		t.Fatalf("the residue this guard names is not present on this tree "+
			"(dropped %d, reencrypted %d), so the guard would be asserting a "+
			"clause about nothing: %s", dropped, sealed, rep)
	}

	got := RetentionText(0)
	if strings.TrimSpace(got) == "" {
		t.Fatalf("disabled retention rendered nothing; an empty string cannot be " +
			"distinguished from a rendering that was never produced")
	}
	lower := strings.ToLower(got)
	// The removal half: a corrupt line nothing could recover is deleted.
	if !strings.Contains(lower, "remove") && !strings.Contains(lower, "drop") {
		t.Fatalf("the ttl-0 policy does not state that a pass still REMOVES "+
			"corrupt line(s) it cannot recover, though a real pass at this "+
			"setting does exactly that: %q", got)
	}
	// The rewrite half: surviving legacy plaintext is sealed.
	if !strings.Contains(lower, "seal") && !strings.Contains(lower, "re-encrypt") &&
		!strings.Contains(lower, "reencrypt") {
		t.Fatalf("the ttl-0 policy does not state that a pass still SEALS "+
			"surviving legacy plaintext: %q", got)
	}
	// And it must not let the operator read it as a no-op.
	if strings.Contains(lower, "nothing is dropped") {
		t.Fatalf("the ttl-0 policy claims nothing is dropped, which a real pass "+
			"at this setting falsifies: %q", got)
	}
}

// TestDisabledRetentionIsNamedForAgeNotForEverything guards the scope of the
// claim. "DISABLED" alone was read as "this setting does nothing"; the rot that
// is off is AGE rot specifically.
//
// THIS ARM WAS VACUOUS ON ITS FIRST WRITING and the control caught it, which is
// the whole reason the control exists. It asserted
// `strings.Contains(strings.ToUpper(got), "AGE")` -- and the PRE-FIX text
// contains "AGE" too, because the word "messAGE" does. A three-letter target
// inside an English sentence is not a scope claim; the arm now requires the
// phrase this fix introduced.
func TestDisabledRetentionIsNamedForAgeNotForEverything(t *testing.T) {
	got := RetentionText(0)
	if !strings.Contains(got, "DISABLED") {
		t.Fatalf("disabled retention is not named as disabled: %q", got)
	}
	if !strings.Contains(got, "DISABLED for AGE") {
		t.Fatalf("the disabled retention text does not scope the claim to AGE, "+
			"so it reads as 'nothing happens at all' while passes still rewrite "+
			"the file: %q", got)
	}
	// The bare word is not evidence: "message" contains "age". Asserted here
	// so the precedent is recorded where the bug was.
	if !strings.Contains("message", "age") {
		t.Fatalf("premise: \"message\" no longer contains \"age\", so the " +
			"note above about why the substring test was vacuous is stale")
	}
}

// TestNegativeRetentionNamesTheResidueToo covers the arm a typo reaches. Trim
// treats any ttl <= 0 identically, so the same residue applies.
func TestNegativeRetentionNamesTheResidueToo(t *testing.T) {
	rep, _, _ := trimFixtureAt(t, -time.Hour)
	dropped, sealed := retentionDroppedOf(rep), retentionReencryptedOf(rep)
	if dropped == 0 || sealed == 0 {
		t.Fatalf("the residue is not present at a negative ttl (dropped %d, "+
			"reencrypted %d): %s", dropped, sealed, rep)
	}
	got := RetentionText(-time.Hour)
	lower := strings.ToLower(got)
	if !strings.Contains(lower, "remove") && !strings.Contains(lower, "drop") {
		t.Fatalf("a negative ttl does not state the residue a real pass at that "+
			"setting performs: %q", got)
	}
	if !strings.Contains(lower, "seal") && !strings.Contains(lower, "re-encrypt") &&
		!strings.Contains(lower, "reencrypt") {
		t.Fatalf("a negative ttl does not state that plaintext is still sealed: "+
			"%q", got)
	}
}

// TestAnEnabledPolicyIsNotMadeToCarryTheOptOutClause is the anti-overreach arm:
// the residue wording belongs to the disabled branches. An enabled policy must
// stay about age, so a fix here cannot turn a real retention window into a
// paragraph of caveats.
func TestAnEnabledPolicyIsNotMadeToCarryTheOptOutClause(t *testing.T) {
	got := RetentionText(DefaultLogTTL)
	if !strings.Contains(got, "older than") {
		t.Fatalf("an enabled ttl no longer states that an aged message is "+
			"dropped: %q", got)
	}
	if strings.Contains(strings.ToUpper(got), "AGE (ttl") {
		t.Fatalf("an enabled ttl is rendered with the opt-out clause: %q", got)
	}
}

// ---------------------------------------------------------------- control ---

// TestControlThePreFixTextIsSilentAboutTheResidue applies the PINNED pre-fix
// retention.go through an overlay and demands the guards FAIL by VALUE.
func TestControlThePreFixTextIsSilentAboutTheResidue(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available; cannot materialise the pinned pre-fix source")
	}
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("module root: %v", err)
	}
	src, err := exec.Command("git", "-C", moduleRoot, "cat-file", "blob",
		retentionPrefixSHA).Output()
	if err != nil {
		t.Skipf("pinned pre-fix blob %s unavailable: %v",
			retentionPrefixSHA[:12], err)
	}
	if !bytes.Contains(src, []byte("nothing in the message log ever rots and the "+
		"log grows without bound")) {
		t.Fatalf("blob %s does not carry the pre-fix wording this fix replaces, "+
			"so it is the wrong source and the guards would fail for a reason "+
			"unrelated to the defect", retentionPrefixSHA[:12])
	}

	target := filepath.Join(moduleRoot, "internal", "mailbox", "retention.go")
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("the overlay target %s does not exist: %v", target, err)
	}

	dir := t.TempDir()
	prefix := filepath.Join(dir, "retention_prefix.go")
	if err := os.WriteFile(prefix, src, 0o644); err != nil {
		t.Fatalf("write pre-fix source: %v", err)
	}
	overlayPath := filepath.Join(dir, "overlay.json")
	overlay, err := json.Marshal(map[string]any{
		"Replace": map[string]string{target: prefix},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	if err := os.WriteFile(overlayPath, overlay, 0o644); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/mailbox/",
		"-run", retentionGuards, "-count=1", "-overlay", overlayPath)
	cmd.Dir = moduleRoot
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("the guards PASSED against the pre-fix text at %s, so neither "+
			"measures the defect it names.\noutput:\n%s",
			retentionPrefixSHA[:12], retentionTail(out))
	}
	// A control that fails to BUILD has failed by absence, not by value.
	if bytes.Contains(out, []byte("build failed")) ||
		bytes.Contains(out, []byte("cannot find package")) ||
		bytes.Contains(out, []byte("undefined:")) ||
		bytes.Contains(out, []byte("too many errors")) {
		t.Fatalf("the pre-fix arm did not COMPILE, so it failed by absence "+
			"rather than by value -- the arms must reference only members "+
			"present on both trees:\n%s", retentionTail(out))
	}
	if !bytes.Contains(out, []byte("--- FAIL")) {
		t.Fatalf("the pre-fix arm failed without an assertion failing (a "+
			"timeout, a panic or a harness error is not a measurement):\n%s",
			retentionTail(out))
	}
	for _, name := range []string{
		"TestDisabledRetentionNamesTheResidueItStillPerforms",
		"TestDisabledRetentionIsNamedForAgeNotForEverything",
		"TestNegativeRetentionNamesTheResidueToo",
	} {
		if !bytes.Contains(out, []byte("--- FAIL: "+name)) {
			t.Fatalf("%s did not fail against the pre-fix text, so that arm "+
				"does not bound the defect it names:\n%s", name, retentionTail(out))
		}
	}
	t.Logf("guards caught the pre-fix text: %s",
		retentionTail(out))
}

// retentionTail is this file's OWN tail helper, and it is deliberately not the
// shared tailOf from legacy_plaintext_rewrite_is_reported_test.go.
//
// MEASURED 2026-12-14: the pre-existing controls stub that file out with an
// empty `package mailbox` so their pinned pre-fix sources still compile, which
// means anything defined THERE does not exist in those overlay runs. Calling the
// shared helper made this file fail to build against them with
//
//	undefined: tailOf
//
// and converted TestThePreFixTreeRetainsTheFutureRecordByValue from a biting
// control into a build failure. A file that a control replaces must not provide
// symbols that other tests depend on.
//
// It slices BYTES rather than lines on purpose: a byte slice needs no escape
// sequences, and the first version of this helper was written with a raw newline
// where a two-character escape belonged, which broke the file outright.
func retentionTail(b []byte) string {
	const keep = 3000
	if len(b) > keep {
		return string(b[len(b)-keep:])
	}
	return string(b)
}
