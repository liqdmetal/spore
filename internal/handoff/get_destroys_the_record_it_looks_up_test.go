package handoff

// A READ THAT DESTROYS ITS SUBJECT, and one error standing for three facts.
//
// THE DEFECT -- `Store.Get` delegated to `List`, and `List` runs through
// `transaction`, which prunes every record whose expiry has passed and then
// WRITES THE PRUNED STORE BACK. A lookup was therefore a mutation.
//
// MEASURED 2026-12-13 at f9658f3 (0 dirty) with one store holding one signed
// record, expires_in 59m59s:
//
//	A  Get(id, now)                 -> found
//	B  Get(id, time.Unix(exp,0))    -> "handoff: not found (or expired and pruned)"
//	C  Get(id, now)                 -> same error        DESTROYED BY B
//	D  List(now)                    -> 0 rows
//	E  Get("0000000000000000", now) -> identical message to C
//	F  ReadOnlyListIncludingExpired -> 0 rows            recovery path lost it too
//
// Two separate harms, and they need separate arms because either could be fixed
// while the other survived:
//
//   - B hurting C: a caller with a skewed clock, or a diagnostic asking about a
//     future instant, permanently deleted a live record for every later reader.
//     `ReadOnlyListIncludingExpired` exists precisely so a read-only diagnostic
//     can see expired state, and it saw nothing either, because the record was
//     no longer on disk.
//   - C vs E: "this record expired" and "there is no such record" point at
//     opposite remedies -- the first says the retention window closed, the
//     second says the id is wrong or the write never landed -- and the error
//     text offered both readings at once.
//
// WHAT THE FIX IS, AND WHAT IT IS NOT. `Get` now reads without mutating and
// distinguishes present-but-expired (`ErrExpired`, wrapped with the expiry)
// from absent (`ErrNotFound`). It does NOT make expired records readable:
// `ErrExpired` still returns no record, so a caller cannot act on one. And it
// does NOT stop retention from pruning: `List` and every write path still drop
// expired records, which is the documented behaviour and is pinned here.
//
// THE NEGATIVE CONTROL BELOW IS DELIBERATELY COMPILING. The pinned pre-fix blob
// declares no `ErrExpired`, so overlaying it verbatim makes this file fail to
// BUILD -- which measures nothing. The overlay therefore appends the sentinel to
// the pinned source and nothing else, so the control exercises the pre-fix
// BEHAVIOUR against post-fix VOCABULARY. That is the defect under test.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pinnedPreFixSHA is a LITERAL commit, never HEAD~1 or a branch name: a
// revision expression re-resolves as commits land, and that slid the "pre-fix"
// blob past the fix in two other repos the same day (llm-toolkit a1117d0,
// rosetta 5495cb8), leaving a control that passed while measuring the fix.
const pinnedPreFixSHA = "f9658f397019909dae38e0cdb5c5d25b20dac843"

// behaviourArms is the -run expression the overlay control re-runs. It selects
// only the arms that describe BEHAVIOUR, so the control cannot recurse into
// itself.
const behaviourArms = "^TestGetReadsWithout"

// getStoreFixture opens a store holding exactly one live signed record and
// returns the store, its path, the record id and its expiry.
func getStoreFixture(t *testing.T) (*Store, string, string, int64) {
	t.Helper()
	e, _, _ := fixtures(t)
	s, p := openTestStore(t)
	must(t, s.Apply(e, e.Message.Terms.Buyer, "0011223344556677", true, time.Now()))
	return s, p, e.Message.Terms.ID, e.Message.Terms.ExpiresAt
}

// TestGetReadsWithoutConflating pins the HONESTY half: an expired record and an
// absent one are different facts with opposite remedies.
//
// OWN ERROR, caught by running the control: this arm and the destruction arm
// were one test, and the expired-lookup assertion fires FIRST, so the pre-fix
// control aborted there and never reached the destruction assertion -- the
// control reported only one of the two harms, and my own check for the word
// "DESTROYED" in its output failed. They are split because the defect has two
// independent harms and each needs its own failing arm.
func TestGetReadsWithoutConflating(t *testing.T) {
	s, _, id, exp := getStoreFixture(t)
	now := time.Now()

	// (A) a live record is found.
	live, err := s.Get(id, now)
	if err != nil {
		t.Fatalf("a live record must be found, got %v", err)
	}
	if live.Latest().Terms.ID != id {
		t.Fatalf("wrong record: %s", live.Latest().Terms.ID)
	}

	// (C) a clock past the expiry reports EXPIRY, not absence.
	_, err = s.Get(id, time.Unix(exp, 0))
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("an expired record must report ErrExpired, got %v", err)
	}
	if errors.Is(err, ErrNotFound) {
		t.Fatalf("an expired record must NOT report ErrNotFound: the remedies are "+
			"opposite (window closed vs id never existed), got %v", err)
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("the expiry error must say 'expired', got %q", err.Error())
	}

	// (F) an id that never existed is a DIFFERENT fact from an expired one.
	_, err = s.Get("0000000000000000", now)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("an absent id must report ErrNotFound, got %v", err)
	}
	if errors.Is(err, ErrExpired) {
		t.Fatalf("an absent id must NOT report ErrExpired: nothing expired, there "+
			"is nothing there, got %v", err)
	}
}

// TestGetReadsWithoutDestroyingTheRecord pins the DESTRUCTIVE half, and it is the
// one that matters more: a READ deleted its own subject.
func TestGetReadsWithoutDestroyingTheRecord(t *testing.T) {
	s, p, id, exp := getStoreFixture(t)
	now := time.Now()

	// (B) the bytes on disk before any read that crosses the expiry.
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read store bytes: %v", err)
	}

	// The expired lookup. Whether it reports the right error is the OTHER arm's
	// job; this one only cares what it did to the file.
	_, _ = s.Get(id, time.Unix(exp, 0))

	// (D) the read must not have written the store. Transaction rewrites the file
	// on EVERY call, so a byte-identical file is the observable.
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read store bytes after: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("Get MUTATED the store: %d bytes became %d. A read must not "+
			"write, and this is how the live record was lost.", len(before), len(after))
	}

	// (E) THE DESTRUCTION ARM: after the expired lookup, the record is still there
	// for a valid clock.
	still, err := s.Get(id, now)
	if err != nil {
		t.Fatalf("the expired lookup DESTROYED a live record (err=%v). This is "+
			"the defect, not a detail: a read deleted its own subject.", err)
	}
	if still.Latest().Terms.ID != id {
		t.Fatalf("wrong surviving record: %s", still.Latest().Terms.ID)
	}

	// (G) the read-only diagnostic path still sees it, which is the recovery
	// surface that was also empty in the measured run.
	rows, err := ReadOnlyListIncludingExpired(p, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatalf("read-only list: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("the read-only diagnostic must still see the record, saw %d", len(rows))
	}

	// (H) a second expired lookup does not accumulate harm either.
	_, _ = s.Get(id, time.Unix(exp+3600, 0))
	if _, err := s.Get(id, now); err != nil {
		t.Fatalf("second expired lookup destroyed the record: %v", err)
	}
}

// TestGetReadsWithoutBreakingRetention pins the OTHER side: the fix must not
// have made expired records immortal. An actual WRITE at an expiring clock is
// still allowed to prune, because that is the documented retention behaviour
// and the retention test in this package depends on it.
func TestGetReadsWithoutBreakingRetention(t *testing.T) {
	s, _, id, exp := getStoreFixture(t)

	// A write at a clock past the expiry prunes, as it always did.
	if err := s.UpdateDelivery(id, "does-not-matter", "begin", nil, time.Unix(exp+1, 0)); err == nil {
		// UpdateDelivery may or may not find the row; either way the store is
		// now written at an expiring clock.
		t.Log("UpdateDelivery accepted at an expiring clock")
	}

	rows, err := s.List(time.Unix(exp+1, 0))
	if err != nil {
		t.Fatalf("List at an expiring clock: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("retention must still prune on a write, saw %d rows", len(rows))
	}

	// And once pruned by that write, the record is genuinely absent -- not
	// "expired", because there is nothing left to expire.
	if _, err := s.Get(id, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a pruned record must report ErrNotFound, got %v", err)
	}
}

// TestControlThePreFixBlobDestroysTheRecordAndConflates runs the pinned pre-fix
// source through a build overlay and demands the behaviour arms FAIL by VALUE.
func TestControlThePreFixBlobDestroysTheRecordAndConflates(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("git not available, so this control has measured nothing")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatal("go not available, so this control has measured nothing")
	}
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("module root: %v", err)
	}
	blob, err := exec.Command("git", "-C", moduleRoot, "cat-file", "blob",
		pinnedPreFixSHA+":internal/handoff/store.go").Output()
	if err != nil {
		t.Fatalf("cannot materialise the pinned pre-fix blob %s: %v",
			pinnedPreFixSHA[:12], err)
	}
	// The blob must genuinely predate the fix, or this control measures the fix.
	for _, absent := range []string{"ErrExpired", "readOnlyRecords"} {
		if bytes.Contains(blob, []byte(absent)) {
			t.Fatalf("the pinned blob %s already contains %q, so this control "+
				"measures nothing", pinnedPreFixSHA[:12], absent)
		}
	}
	// Pre-fix `Get` delegated to `List`, which is the mutation. If that shape is
	// gone from the pin, the pin is wrong.
	if !bytes.Contains(blob, []byte("func (s *Store) Get(id string, now time.Time) (Record, error) {\n\trows, err := s.List(now)")) {
		t.Fatalf("the pinned blob does not have the pre-fix Get-through-List " +
			"shape, so this control is not measuring the defect")
	}

	// Append ONLY the sentinel, so the package compiles and the arms can fail on
	// BEHAVIOUR. A control that dies of `undefined: ErrExpired` is a build
	// error, not a failing control, and measures nothing.
	pre := append([]byte{}, blob...)
	pre = append(pre, []byte("\n\nvar ErrExpired = errors.New(\"handoff: expired\")\n")...)

	dir := t.TempDir()
	prefixPath := filepath.Join(dir, "store_prefix.go")
	if err := os.WriteFile(prefixPath, pre, 0o644); err != nil {
		t.Fatalf("write pre-fix source: %v", err)
	}
	target := filepath.Join(moduleRoot, "internal", "handoff", "store.go")
	overlayPath := filepath.Join(dir, "overlay.json")
	overlay, err := json.Marshal(map[string]any{
		"Replace": map[string]string{target: prefixPath},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	if err := os.WriteFile(overlayPath, overlay, 0o644); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/handoff/",
		"-run", behaviourArms, "-count=1", "-overlay", overlayPath)
	cmd.Dir = moduleRoot
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("the behaviour arms PASSED against pre-fix store.go %s, so at "+
			"least one does not measure the defect it names:\n%s",
			pinnedPreFixSHA[:12], tailOf(out))
	}
	// Fail by absence is not fail by value.
	for _, absent := range [][]byte{
		[]byte("build failed"), []byte("cannot find package"),
		[]byte("undefined:"), []byte("too many errors"),
		[]byte("[build failed]"),
	} {
		if bytes.Contains(out, absent) {
			t.Fatalf("the pre-fix arm did not COMPILE (%s), so it failed by "+
				"absence rather than by value:\n%s", absent, tailOf(out))
		}
	}
	// And it must name the facts it was measuring, not just any failure. BOTH
	// harms must be visible: the destructive one leaves the store mutated, and the
	// conflated one reports the wrong sentinel. OWN ERROR, caught by running: this
	// first demanded the literal word "DESTROYED" and went red because the
	// mutation assertion fires before the destruction assertion, so the output
	// said "Get MUTATED the store: 1433 bytes became 79" -- the same harm, named
	// one step earlier. Demanding one particular phrase measured my phrasing, not
	// the defect.
	for _, want := range [][]byte{[]byte("ErrExpired")} {
		if !bytes.Contains(out, want) {
			t.Fatalf("the pre-fix arm failed without naming %q, so it may have "+
				"failed on a fixture error rather than the defect:\n%s", want, tailOf(out))
		}
	}
	if !bytes.Contains(out, []byte("MUTATED")) && !bytes.Contains(out, []byte("DESTROYED")) {
		t.Fatalf("the pre-fix arm did not report the destructive harm (a read "+
			"rewriting the store, or the record being lost), so the destruction arm "+
			"may not be measuring it:\n%s", tailOf(out))
	}
	t.Logf("control bites by value:\n%s", tailOf(out))
}

// tailOf returns the last few lines of a combined output, for an assertion
// message that names what happened instead of dumping the whole run.
func tailOf(out []byte) string {
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) > 14 {
		lines = lines[len(lines)-14:]
	}
	return strings.Join(lines, "\n")
}
