package mailbox

// The unreadable-line backlog had NO retention control at all.
//
// THE DEFECT, MEASURED ON THIS TREE 2026-12-07
// -------------------------------------------
// Trim preserves lines that are SHAPED like a sealed record but do not open
// under the key in force, and it does so VERBATIM and FOR EVER. That default is
// right -- a rotated log key is indistinguishable from damage, and rewriting the
// file under a rotated key destroys the only copy of a mailbox. What was missing
// is the CONTROL.
//
// Measured before this change: 3 sealed-shaped corrupt lines appended to a real
// messages.log survived FOUR trim passes spanning THREE simulated years. kept
// went 1 -> 0, rotted 1, unreadable 3, and the file held at 279 bytes throughout
// every pass. No flag, no CLI surface and no method could ever remove them.
//
// Product bar 4 / P0-5 says anything this messenger persists about messages
// either has a retention policy the USER controls or the "compostable" claim is
// false. A log whose unreadable tail can never be reclaimed is not compostable,
// so the absence of a control is the defect -- not the default.
//
// WHAT IS FIXED AND WHAT IS NOT
// -----------------------------
// Fixed: SetReclaimUnreadable(true) makes Trim drop those lines and count them in
// TrimReport.Reclaimed, which sits on the Lost side because the bytes are gone.
// The one rendering of a pass states the reclaim in its own words.
//
// NOT claimed: that reclaiming is ever the RIGHT call. If the key was merely
// rotated, reclaiming destroys recoverable mail. That is why it is opt-in, OFF
// by default, and why the default path is pinned here as UNCHANGED.
//
// WHY THIS FILE REACHES THE NEW MEMBERS BY REFLECTION
// ---------------------------------------------------
// This package's other pre-fix controls overlay an OLD log.go and then rungo
// test on the whole package, which compiles EVERY file here. A direct call to
// SetReclaimUnreadable would therefore break those controls with a BUILD failure
// -- and this repository's own rule (trimalert_repair_is_announced_test.go) says
// a build failure is a control that measured nothing and must never be counted
// as a pass. Reflection keeps this file compiling against both trees, so the
// existing controls keep measuring their own defects.
//
// The guard arms call the new members through reflect and SKIP with a stated
// reason when they are absent (they are absent only on the pre-fix tree, where
// the guard is not the thing under test). The counter-arms use only members
// present on both trees, so they are the ones that must be green on both.

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// sealedShapedLine has a sealed record's SHAPE: standard base64, long enough to
// be a nonce plus an AEAD tag. Trim preserves these because that shape cannot
// tell a rotated key from a damaged record.
const sealedShapedLine = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// logWithBacklog returns a real log holding one message plus n sealed-shaped
// unreadable lines, and its path.
func logWithBacklog(t *testing.T, n int) (*MessageLog, string) {
	t.Helper()
	l, path := newTestLog(t)
	if err := l.Add(msg("tx-1", "hello", time.Now().Unix())); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := f.WriteString(sealedShapedLine + "\n"); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenLog(path, testLogKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return reopened, path
}

func countBacklog(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(raw), sealedShapedLine)
}

// setReclaim calls SetReclaimUnreadable through reflect, skipping with a reason
// when the tree under test predates the control.
func setReclaim(t *testing.T, l *MessageLog, v bool) {
	t.Helper()
	m := reflect.ValueOf(l).MethodByName("SetReclaimUnreadable")
	if !m.IsValid() {
		t.Skip("this tree has no SetReclaimUnreadable: the guard describes the " +
			"fixed tree, and a build-time call would break the package's other " +
			"pre-fix controls")
	}
	m.Call([]reflect.Value{reflect.ValueOf(v)})
}

func reclaimsUnreadable(t *testing.T, l *MessageLog) bool {
	t.Helper()
	m := reflect.ValueOf(l).MethodByName("ReclaimsUnreadable")
	if !m.IsValid() {
		t.Skip("this tree has no ReclaimsUnreadable")
	}
	return m.Call(nil)[0].Bool()
}

// reclaimedOf reads TrimReport.Reclaimed through reflect, skipping when absent.
func reclaimedOf(t *testing.T, rep TrimReport) int {
	t.Helper()
	f := reflect.ValueOf(rep).FieldByName("Reclaimed")
	if !f.IsValid() {
		t.Skip("this tree has no TrimReport.Reclaimed")
	}
	return int(f.Int())
}

// THE GUARD: an operator can reclaim the backlog, and the pass says so.
func TestAnOperatorCanReclaimTheUnreadableBacklog(t *testing.T) {
	l, path := logWithBacklog(t, 3)
	setReclaim(t, l, true)
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}

	got := reclaimedOf(t, rep)
	if got != 3 {
		t.Fatalf("the operator asked to reclaim 3 unreadable lines and the pass "+
			"reported Reclaimed=%d: %s", got, rep)
	}
	if rep.Unreadable != 3 {
		t.Fatalf("the pass must still say how many lines were affected: %s", rep)
	}
	if left := countBacklog(t, path); left != 0 {
		t.Fatalf("reclaim was requested and %d line(s) survived the rewrite", left)
	}
}

// A reclaim is a LOSS: destroying mail must never render as a clean pass.
func TestAReclaimIsReportedAsALoss(t *testing.T) {
	l, _ := logWithBacklog(t, 3)
	setReclaim(t, l, true)
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	if n := reclaimedOf(t, rep); n == 0 {
		t.Fatalf("nothing was reclaimed, so this arm measured nothing: %s", rep)
	}
	if !rep.Lost() {
		t.Fatalf("a pass that destroyed unreadable line(s) did not report a "+
			"loss: %s", rep)
	}
	if !strings.Contains(strings.ToLower(rep.String()), "reclaimed") {
		t.Fatalf("the one rendering of a trim pass must state the reclaim, "+
			"because those bytes are unrecoverable: %s", rep)
	}
}

// The policy in force is readable, so a report can name what produced it.
func TestTheReclaimPolicyInForceIsReadable(t *testing.T) {
	l, _ := logWithBacklog(t, 1)
	if reclaimsUnreadable(t, l) {
		t.Fatal("reclaim is ON by default, which would delete mail that a " +
			"rotated key can still open")
	}
	setReclaim(t, l, true)
	if !reclaimsUnreadable(t, l) {
		t.Fatal("the setter did not take effect")
	}
}

// COUNTER-ARM, green on BOTH trees: the default is unchanged, so a rotated key
// can still recover the bytes. Uses only members present on both trees.
func TestByDefaultTheBacklogIsPreservedThroughManyPasses(t *testing.T) {
	l, path := logWithBacklog(t, 3)
	now := time.Now()
	for year := 0; year < 4; year++ {
		if _, err := l.Trim(now.Add(time.Duration(year)*365*24*time.Hour),
			DefaultLogTTL); err != nil {
			t.Fatal(err)
		}
		if left := countBacklog(t, path); left != 3 {
			t.Fatalf("year %d: %d of 3 sealed-shaped line(s) survived, so the "+
				"default is not the preserve-for-ever behaviour this pin "+
				"describes", year, left)
		}
	}
}

// ABSENT != ZERO: a log with nothing unreadable is not a destruction.
func TestAReclaimWithNothingUnreadableIsNotALoss(t *testing.T) {
	l, _ := newTestLog(t)
	if err := l.Add(msg("tx-clean", "hi", time.Now().Unix())); err != nil {
		t.Fatal(err)
	}
	setReclaim(t, l, true)
	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatal(err)
	}
	if n := reclaimedOf(t, rep); n != 0 {
		t.Fatalf("a clean log reported %d reclaimed lines: %s", n, rep)
	}
	if rep.Lost() {
		t.Fatalf("a clean log with reclaim on reported a loss: %s", rep)
	}
}
