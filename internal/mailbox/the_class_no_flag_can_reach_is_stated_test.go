package mailbox

// THE THIRD PRESERVED CLASS HAD NO SENTENCE ON THE OPERATOR'S ONE SURFACE.
//
// Trim writes back three populations it could not turn into a message, and
// RetentionText / RetentionTextFor named two of them:
//
//   deleted-looking garbage  -- REMOVED, counted Dropped
//   sealed-shaped, key won't open -- KEPT FOR EVER unless -reclaim-unreadable
//   the key DID open it, plaintext is not a Message -- ALSO KEPT FOR EVER
//
// The third had no clause anywhere in the rendering. MEASURED 2026-12-22 on
// DESKTOP-V52NF2O, driving the real Trim over a log holding one live message,
// one line sealed under the SAME key whose plaintext was
// `not-json-but-the-key-opened-it`, and one line sealed under a DIFFERENT key,
// at every ttl and both reclaim settings:
//
//      ttl    reclaim  Unparsed  Unreadable  Reclaimed  unparsable survives
//      0s     false    1         1           0          true
//      0s     true     1         1           1          true
//      720h   false    1         1           0          true
//      720h   true     1         1           1          true
//
// So the line survives EVERY setting -- and all four rows rendered a string
// that mentioned it ZERO times, while the sentence that WAS there named
// -reclaim-unreadable as the bound. An operator reading that would conclude
// arming the flag bounds the log; a log of these lines grows for ever with the
// flag armed. The design is right (the bytes are AEAD-authenticated and their
// plaintext is readable right now, so nothing may destroy them); the missing
// fact is that no control reaches them.
//
// WHY THIS IS BAR 4 AND NOT WORDING. ROADMAP-PRODUCTION.md bar 4: "the
// data-at-rest story matches the data-on-chain story", and P0-5: anything this
// messenger persists about messages "either has a retention policy the user
// controls or it is not a compostable messenger". A retained class the user
// cannot see and no flag can bound is the indefinite retention P0-5 forbids,
// stated nowhere.
//
// WHY THE RENDERER IS REACHED BY REFLECTION. This package's pre-fix controls
// swap in OLD source through `go test -overlay` and compile EVERY file here, so
// a direct call to RetentionTextFor breaks them with `undefined:` -- a control
// that dies of a build error measured nothing. RetentionTextFor exists on both
// trees, so reflection is enough and nothing here names any new symbol.
//
// NOT CLAIMED: that reclaiming these lines is ever right. Nothing can reclaim
// them: the flag is documented against lines the key would NOT open, and these
// opened.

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

// preFixRetentionReclaimSHA is internal/mailbox/retention_reclaim.go BEFORE this
// fix, as a literal BLOB id. The negative control reads it BY VALUE, so no arm
// here can be satisfied by the fixed file describing itself.
const preFixRetentionReclaimSHA = "9644c2f66e3f43d3147dc130c2b2b1592929a9b9"

// unparsableProbeLine is the plaintext of the line the key CAN open and whose
// content is not a Message. Kept as a constant so the survival check and the
// fixture cannot disagree about what they are looking for.
const unparsableProbeLine = "not-json-but-the-key-opened-it"

// renderPolicy reaches the reclaim-aware renderer without naming it.
func renderPolicy(t *testing.T, ttl time.Duration, reclaim bool) string {
	t.Helper()
	fn := reflect.ValueOf(RetentionTextFor)
	out := fn.Call([]reflect.Value{
		reflect.ValueOf(ttl), reflect.ValueOf(reclaim)})
	return out[0].String()
}

// twoClassLog builds the fixture the measurement above used: one live message,
// one line sealed under THIS key whose plaintext is not a message, and one line
// sealed under a DIFFERENT key.
//
// The foreign-key line is not decoration. Without it a sentence saying
// "-reclaim-unreadable does not reach the unparsable class" could be true of a
// log where that flag destroys nothing at all, which is a different fact and a
// weaker one.
func twoClassLog(t *testing.T) (*MessageLog, string) {
	t.Helper()
	l, path := newTestLog(t)
	if err := l.Add(msg("live-1", "the live message", time.Now().Unix())); err != nil {
		t.Fatalf("Add live: %v", err)
	}
	appendLine := func(line []byte) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatalf("open append: %v", err)
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			f.Close()
			t.Fatalf("append: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	}
	// Sealed under the key in force: AEAD authenticates it, the plaintext is
	// simply not a Message.
	mine, err := l.sealLine([]byte(unparsableProbeLine))
	if err != nil {
		t.Fatalf("sealLine (this key): %v", err)
	}
	appendLine(mine)
	// Sealed under a different key: the class -reclaim-unreadable DOES name.
	otherKey := make([]byte, 32)
	for i := range otherKey {
		otherKey[i] = byte(i + 90)
	}
	otherLog, err := OpenLog(filepath.Join(t.TempDir(), "other.log"), otherKey)
	if err != nil {
		t.Fatalf("OpenLog (other key): %v", err)
	}
	foreign, err := otherLog.sealLine([]byte(`{"kind":"text","txid":"foreign"}`))
	if err != nil {
		t.Fatalf("sealLine (other key): %v", err)
	}
	appendLine(foreign)
	reopened, err := OpenLog(path, testLogKey(t))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	return reopened, path
}

// unparsableSurvives reports whether the on-disk log still holds a line that
// opens under the key in force to the probe plaintext.
func unparsableSurvives(t *testing.T, l *MessageLog, path string) bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if pt, ok := l.openLine([]byte(line)); ok && string(pt) == unparsableProbeLine {
			return true
		}
	}
	return false
}

// THE MEASUREMENT THIS FIX IS BUILT ON. If it ever inverts, every sentence in
// the renderer is describing a pass that cannot happen.
//
// The reclaim-ON rows carry the load: they show the flag reaching the FOREIGN
// class (Reclaimed 1) in the same pass that leaves the decryptable class on
// disk. So "the flag does not reach this class" is measured, not asserted over
// a log where the flag reached nothing.
func TestTheDecryptableUnparsableLineSurvivesEverySetting(t *testing.T) {
	for _, ttl := range []time.Duration{DefaultLogTTL, 0} {
		for _, reclaim := range []bool{false, true} {
			l, path := twoClassLog(t)
			setReclaim(t, l, reclaim)

			rep, err := l.Trim(time.Now(), ttl)
			if err != nil {
				t.Fatalf("ttl=%v reclaim=%v: Trim: %v", ttl, reclaim, err)
			}

			// The fixture premise: one live message, and BOTH preserved classes
			// present. A guard on a fixture missing them would measure nothing.
			if rep.Kept != 1 {
				t.Fatalf("ttl=%v reclaim=%v: Kept=%d, expected 1 -- the fixture "+
					"must leave exactly one real message", ttl, reclaim, rep.Kept)
			}
			if got := unparsedOf(rep); got != 1 {
				t.Fatalf("ttl=%v reclaim=%v: Unparsed=%d, expected 1 -- the fixture "+
					"must carry exactly one line this key opened whose plaintext is "+
					"not a message", ttl, reclaim, got)
			}
			if rep.Unreadable != 1 {
				t.Fatalf("ttl=%v reclaim=%v: Unreadable=%d, expected 1 -- the "+
					"foreign-key line must be present, or the reclaim contrast below "+
					"is empty", ttl, reclaim, rep.Unreadable)
			}
			gotReclaimed := reclaimedOf(t, rep)
			if reclaim {
				if gotReclaimed != 1 {
					t.Fatalf("ttl=%v reclaim=on: Reclaimed=%d, expected 1 -- the flag "+
						"must reach the foreign-key class in this very pass, or "+
						"'does not reach the unparsable class' is true only because "+
						"it reaches nothing", ttl, gotReclaimed)
				}
			} else if gotReclaimed != 0 {
				t.Fatalf("ttl=%v reclaim=off: Reclaimed=%d, expected 0 -- the "+
					"default pass must preserve", ttl, gotReclaimed)
			}

			if !unparsableSurvives(t, l, path) {
				t.Fatalf("ttl=%v reclaim=%v: the line this key opened was REMOVED by "+
					"the pass. It is authenticated under the key in force and its "+
					"plaintext is readable now, so destroying it loses the one "+
					"corrupt class that nothing else can recover", ttl, reclaim)
			}
		}
	}
}

// THE GUARD: every branch of the one rendering says what happens to the class
// no flag can reach.
func TestThePolicyNamesTheClassNoFlagCanReach(t *testing.T) {
	// Tolerant on phrasing, strict on substance: a reader must be told (a) that
	// this class exists -- a line the key opened that is not a message -- and
	// (b) that -reclaim-unreadable does not reach it.
	namesClass := func(s string) bool {
		lower := strings.ToLower(s)
		opened := strings.Contains(lower, "did open") ||
			strings.Contains(lower, "decrypted")
		notMessage := strings.Contains(lower, "not a message") ||
			strings.Contains(lower, "plaintext is not")
		return opened && notMessage
	}
	namesTheGap := func(s string) bool {
		lower := strings.ToLower(s)
		return strings.Contains(lower, "does not reach") ||
			strings.Contains(lower, "no control") ||
			strings.Contains(lower, "cannot reach")
	}

	for _, ttl := range []time.Duration{DefaultLogTTL, 0, -time.Hour} {
		for _, reclaim := range []bool{false, true} {
			text := renderPolicy(t, ttl, reclaim)
			if !namesClass(text) {
				t.Fatalf("ttl=%v reclaim=%v: the one rendering of retention does not "+
					"name the class this key opens and whose plaintext is not a "+
					"message, so an operator cannot know those bytes are retained: %q",
					ttl, reclaim, text)
			}
			if !namesTheGap(text) {
				t.Fatalf("ttl=%v reclaim=%v: the rendering names the class but not the "+
					"fact that NO setting reaches it. With -reclaim-unreadable named "+
					"beside it as the bound, a reader concludes the log is bounded "+
					"when it is not: %q", ttl, reclaim, text)
			}
		}
	}
}

// The earlier residues must survive this fix, or it traded one silence for
// another. Pinned specifically because the change touched all three branches.
func TestTheEarlierRetentionResiduesSurvive(t *testing.T) {
	enabled := strings.ToLower(renderPolicy(t, DefaultLogTTL, false))
	for _, want := range []string{"older than", "cannot be proven", "ahead",
		"kept for ever"} {
		if !strings.Contains(enabled, want) {
			t.Fatalf("the enabled branch lost a residue pinned before this change "+
				"(%q missing): %q", want, enabled)
		}
	}
	disabled := strings.ToLower(renderPolicy(t, 0, false))
	for _, want := range []string{"disabled for age", "without bound", "seal"} {
		if !strings.Contains(disabled, want) {
			t.Fatalf("the disabled branch lost a residue pinned before this change "+
				"(%q missing): %q", want, disabled)
		}
	}
	// And the reclaim distinction the previous fix introduced must still be
	// visible, in both directions.
	off := renderPolicy(t, DefaultLogTTL, false)
	on := renderPolicy(t, DefaultLogTTL, true)
	if off == on {
		t.Fatalf("reclaim off and on render the same sentence, but the two "+
			"settings have opposite consequences on the foreign-key class: %q", off)
	}
	if !strings.Contains(strings.ToLower(on), "destroyed at every pass") {
		t.Fatalf("reclaim ON no longer states what it does: %q", on)
	}
}

// retentionClassGuardName is the arm the overlay control re-runs by name.
const retentionClassGuardName = "TestThePolicyNamesTheClassNoFlagCanReach"

// NEGATIVE CONTROL: the pinned pre-fix renderer must fail THIS guard's own
// assertion, by value and not by a build error.
func TestThePreFixRendererNeverNamedTheClassNoFlagCanReach(t *testing.T) {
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
		preFixRetentionReclaimSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v",
			preFixRetentionReclaimSHA, err)
	}
	source := string(out)

	// The pin is aimed at the right artifact: the pre-fix file must carry the
	// renderer, and must NOT already name the decryptable class.
	if !strings.Contains(source, "func RetentionTextFor(") {
		t.Fatalf("the pinned blob does not carry RetentionTextFor; the pin is "+
			"aimed at the wrong artifact. blob=%s", preFixRetentionReclaimSHA)
	}
	if strings.Contains(strings.ToLower(source), "not a message") &&
		strings.Contains(strings.ToLower(source), "does not reach") {
		t.Fatalf("the pinned blob ALREADY names the decryptable class and the "+
			"gap, so it cannot be a negative control. blob=%s",
			preFixRetentionReclaimSHA)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "retention_reclaim.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix retention_reclaim.go: %v", err)
	}
	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "retention_reclaim.go"): replacement,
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
		"-run", "^"+retentionClassGuardName+"$", "-overlay", overlayPath)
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
	// And it must be this guard that fails, for the reason this fix is about.
	if !strings.Contains(text, "does not name the class") &&
		!strings.Contains(text, "does not name the class this key opens") &&
		!strings.Contains(text, "not the fact that NO setting reaches it") {
		t.Fatalf("the control went red for some OTHER reason, so it is not "+
			"measuring this defect. Control output:\n%s", text)
	}
}
