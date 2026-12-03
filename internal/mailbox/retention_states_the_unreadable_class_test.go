package mailbox

// THE ONE RENDERING OF RETENTION NAMED THREE OF ITS FOUR CONSEQUENCES.
//
// RetentionText is documented at the top of retention.go as "the ONE rendering of
// the message log's retention policy", and both daemons print it once at startup
// so an operator can see which policy is actually in force.
//
// A log line SHAPED like a sealed record that will not open under the key in
// force is a fourth class, and Trim treats it in a way no TTL can describe: by
// default it is written back VERBATIM and therefore retained FOR EVER. That is
// unbounded retention on a mailbox whose promise is being compostable, and it is
// the one corrupt class a default pass never removes.
//
// MEASURED 2026-12-15 at 68bbbbc, driving the real Trim over a log holding one
// live message plus two sealed-shaped unopenable lines, at each ttl and each
// reclaim setting:
//
//	ttl    reclaim  Reclaimed  Unreadable  shaped lines left
//	720h   false    0          2           2   (for ever)
//	720h   true     2          2           0
//	0s     false    0          2           2   (for ever)
//	0s     true     2          2           0
//
// All four rows rendered the IDENTICAL RetentionText string, and that string
// mentioned the class ZERO times. The disabled branches were worse than silent:
// they said "a pass still REMOVES corrupt line(s) that nothing could ever
// recover", which is true of a garbage line and FALSE of this class -- the one
// corrupt class a default pass keeps for ever.
//
// THE CONTROL EXISTED AND THE ANNOUNCEMENT COULD NOT REACH IT.
// MessageLog.ReclaimsUnreadable and Mailbox.ReclaimsUnreadable were both added
// with the docstring "so a startup line can state which one is active rather
// than leaving the operator to assume the default". MEASURED at 68bbbbc: zero
// production callers. The predicate answered a question nothing asked, while the
// line that needed it was the one printing the policy.
//
// WHAT THIS GUARD PINS
// --------------------
//  1. The rendered policy distinguishes reclaim OFF from reclaim ON. Those are
//     opposite consequences on the same bytes, so one sentence cannot serve both.
//  2. The rendered policy names the class at all, in every branch.
//  3. The enabled branch still states its three previously-pinned residues --
//     this fix must not cost the earlier ones.
//  4. The measurement above holds: OFF leaves the shaped lines on disk and ON
//     destroys them. If that ever inverts, the text is describing a pass that
//     cannot happen.
//
// WHY THE RECLAIM MEMBERS ARE REACHED BY REFLECTION
// -------------------------------------------------
// This package's pre-fix controls apply an OLD retention.go through
// `go test -overlay` and compile EVERY file here. A direct call to
// RetentionTextFor, SetReclaimUnreadable or ReclaimsUnreadable therefore broke
// five pre-existing controls with `undefined: ...` -- they failed by ABSENCE
// rather than by value, which this repository's own rule says is a control that
// measured nothing. Reflection keeps this file compiling against both trees.
//
// The arms SKIP with a stated reason when a new member is absent (it is absent
// only on the pre-fix tree, where this guard is not the thing under test). The
// arms that use only members present on both trees must stay green on both, so
// they are the ones with no skip path.
//
// NOT CLAIMED: that reclaiming is ever right. A rotated key looks exactly like
// damage, which is why it is opt-in and off by default. This guard is about the
// ANNOUNCEMENT being able to say which of the two is armed.

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// retentionTextFor reaches the reclaim-aware renderer.
func retentionTextFor(t *testing.T, ttl time.Duration, reclaim bool) string {
	t.Helper()
	fn := reflect.ValueOf(RetentionTextFor)
	out := fn.Call([]reflect.Value{
		reflect.ValueOf(ttl), reflect.ValueOf(reclaim)})
	return out[0].String()
}

// shapedLinesLeft counts still-present sealed-shaped lines on disk. It is NOT
// countBacklog: that helper counts the full literal, and the exact literal is
// what Trim writes back, so both work -- but this one is written against the
// prefix alone so a line that survived with any suffix is still seen.
func shapedLinesLeft(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.Count(string(raw), strings.TrimRight(sealedShapedLine, "="))
}

// driveTrim runs a real Trim over a log holding one message plus two
// sealed-shaped unopenable lines, and returns the report and the survivors.
//
// It reuses this package's setReclaim and reclaimedOf, which reach the new
// members BY REFLECTION and SKIP with a stated reason when the tree under test
// predates them. Duplicating those helpers here is what collided: the package
// already had them, for exactly this reason.
func driveTrim(t *testing.T, ttl time.Duration, reclaim bool) (TrimReport, int) {
	t.Helper()
	l, path := logWithBacklog(t, 2)
	setReclaim(t, l, reclaim)
	rep, err := l.Trim(time.Now(), ttl)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	return rep, shapedLinesLeft(t, path)
}

// The measurement itself: if this inverts, every sentence below is describing a
// pass that cannot happen.
func TestTheReclaimSettingIsWhatDecidesTheShapedLinesFate(t *testing.T) {
	for _, ttl := range []time.Duration{DefaultLogTTL, 0} {
		rep, left := driveTrim(t, ttl, false)
		if got := reclaimedOf(t, rep); got != 0 {
			t.Fatalf("ttl=%v reclaim=off: Reclaimed=%d, expected 0 -- the default "+
				"path is not supposed to destroy these", ttl, got)
		}
		if left < 2 {
			t.Fatalf("ttl=%v reclaim=off: only %d shaped line(s) left, expected 2 -- "+
				"the default pass destroyed lines it must preserve", ttl, left)
		}

		rep, left = driveTrim(t, ttl, true)
		if got := reclaimedOf(t, rep); got < 2 {
			t.Fatalf("ttl=%v reclaim=on: Reclaimed=%d, expected >=2", ttl, got)
		}
		if left != 0 {
			t.Fatalf("ttl=%v reclaim=on: %d shaped line(s) still on disk, expected 0",
				ttl, left)
		}
	}
}

// The guard: the two settings must not render the same sentence.
func TestTheRenderedPolicyDistinguishesReclaimOnFromOff(t *testing.T) {
	for _, ttl := range []time.Duration{DefaultLogTTL, 0, -time.Hour} {
		off := retentionTextFor(t, ttl, false)
		on := retentionTextFor(t, ttl, true)
		if off == on {
			t.Fatalf("ttl=%v renders the SAME policy whether reclaim is off or on, "+
				"but the two settings have opposite consequences on the same bytes: %q",
				ttl, off)
		}
	}
}

func TestEveryBranchNamesThePreservedForEverClass(t *testing.T) {
	// The class has to be recognisable without requiring one exact phrase: what
	// matters is that a reader is told which bytes no TTL can reach.
	namesClass := func(s string) bool {
		lower := strings.ToLower(s)
		shaped := strings.Contains(lower, "sealed record") ||
			strings.Contains(lower, "sealed-shaped")
		forever := strings.Contains(lower, "for ever") ||
			strings.Contains(lower, "forever") ||
			strings.Contains(lower, "destroyed at every pass")
		return shaped && forever
	}

	for _, ttl := range []time.Duration{DefaultLogTTL, 0, -time.Hour} {
		for _, reclaim := range []bool{false, true} {
			text := retentionTextFor(t, ttl, reclaim)
			if !namesClass(text) {
				t.Fatalf("ttl=%v reclaim=%v: the one rendering of retention does not "+
					"say what happens to a sealed-shaped line that will not open: %q",
					ttl, reclaim, text)
			}
		}
	}
}

// The earlier residues must survive this fix, or it has traded one silence for
// another.
func TestTheEarlierResiduesSurvive(t *testing.T) {
	enabled := strings.ToLower(retentionTextFor(t, DefaultLogTTL, false))
	for _, want := range []string{"older than", "cannot be proven", "ahead"} {
		if !strings.Contains(enabled, want) {
			t.Fatalf("the enabled branch lost a residue pinned before this change "+
				"(%q missing): %q", want, enabled)
		}
	}

	disabled := strings.ToLower(retentionTextFor(t, 0, false))
	for _, want := range []string{"disabled for age", "without bound", "seal"} {
		if !strings.Contains(disabled, want) {
			t.Fatalf("the disabled branch lost a residue pinned before this change "+
				"(%q missing): %q", want, disabled)
		}
	}
}

// RetentionText is the reclaim-unknown entry point, and unknown must not be
// silently read as ON -- claiming the destructive policy on every call would be
// the worst possible default.
func TestTheDefaultRenderingDoesNotClaimReclaimIsOn(t *testing.T) {
	plain := RetentionText(DefaultLogTTL)
	on := retentionTextFor(t, DefaultLogTTL, true)
	if plain == on {
		t.Fatalf("RetentionText(ttl) renders the RECLAIM-ON sentence, so a caller "+
			"that never asked about reclaim is told the destructive policy is armed: %q",
			plain)
	}
	if !strings.Contains(strings.ToLower(plain), "kept for ever") {
		t.Fatalf("RetentionText(ttl) does not state the default (kept for ever) "+
			"consequence: %q", plain)
	}
}

// The predicate that had no caller now has one, and it must answer the question
// the announcement asks.
func TestReclaimsUnreadableReportsThePolicyInForce(t *testing.T) {
	l, _ := logWithBacklog(t, 0)
	if reclaimsUnreadable(t, l) {
		t.Fatal("a fresh log reports reclaim ON; it is off by default and must stay so")
	}
	setReclaim(t, l, true)
	if !reclaimsUnreadable(t, l) {
		t.Fatal("after SetReclaimUnreadable(true) the log still reports reclaim OFF, " +
			"so the startup line would state the opposite of the policy in force")
	}
	setReclaim(t, l, false)
	if reclaimsUnreadable(t, l) {
		t.Fatal("after SetReclaimUnreadable(false) the log still reports reclaim ON")
	}
}
