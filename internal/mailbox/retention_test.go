package mailbox

import (
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// P0-5, fourth pass: the surface that ANNOUNCES the retention policy stated the
// inverse of what the policy does.
//
// Both daemons echoed the flag back:
//
//	mailbox run   -> "mailbox: message log is ENCRYPTED; retention 0s"
//	mailbox host  -> "... log retention 0s, auto-burn=false"
//
// MEASURED 2026-11-28 against the tree before this fix, one instrument, the
// shipped format strings verbatim:
//
//	ttl=0s        local "retention 0s"        hosted "log retention 0s"
//	ttl=-1h0m0s   local "retention -1h0m0s"   hosted "log retention -1h0m0s"
//	ttl=720h0m0s  local "retention 720h0m0s"  hosted "log retention 720h0m0s"
//
// Both flags document ttl <= 0 as DISABLING rot, and Trim enforces age drops
// only inside `if ttl > 0`. So "retention 0s" names a zero-length retention
// window while the real behaviour is that NOTHING ever rots and the log grows
// without bound. Zero and negative are also indistinguishable from each other,
// so a typo'd -log-ttl silently disables the compost model instead of failing.
//
// This is roadmap P0-5 in the one place it can still fail after the drop
// counting was fixed: the mailbox forgets nothing, and says it forgets
// everything immediately.
// ---------------------------------------------------------------------------

// TestDisabledRetentionIsNotRenderedAsAZeroLengthWindow is the core guard, and
// it is stated as the operator's question: does this line tell me my mailbox
// rots its messages?
func TestDisabledRetentionIsNotRenderedAsAZeroLengthWindow(t *testing.T) {
	got := RetentionText(0)
	t.Logf("disabled retention renders as: %q", got)

	// ANTI-VACUITY: a renderer that returns "" satisfies "does not say 0s"
	// without answering anything.
	if strings.TrimSpace(got) == "" {
		t.Fatalf("disabled retention rendered nothing; an empty string cannot be " +
			"distinguished from a rendering that was never produced")
	}
	// The defect itself: "0s" is a zero-length window, which is the opposite of
	// a disabled one.
	if strings.Contains(got, "0s") {
		t.Fatalf("disabled retention is rendered as a window of %q -- that reads "+
			"as 'messages are dropped after zero seconds', while the code drops "+
			"nothing for age when ttl <= 0", got)
	}
	if !strings.Contains(got, "DISABLED") {
		t.Fatalf("disabled retention is not named as disabled: %q", got)
	}
	// The consequence, not just the label: an operator who reads DISABLED must
	// learn that the log stops rotting.
	if !strings.Contains(strings.ToLower(got), "nothing") ||
		!strings.Contains(strings.ToLower(got), "without bound") {
		t.Fatalf("disabled retention does not state what it costs (that nothing "+
			"rots and the log grows without bound): %q", got)
	}
}

// TestNegativeRetentionNamesTheMistakeInsteadOfEchoingIt guards the arm a typo
// reaches: Trim treats any ttl <= 0 the same, so -log-ttl 30m is a silent
// disable. Echoing "-30m0s" back reads as a negative window, i.e. a bug in the
// daemon, and says nothing about rot being off.
func TestNegativeRetentionNamesTheMistakeInsteadOfEchoingIt(t *testing.T) {
	got := RetentionText(-30 * time.Minute)
	t.Logf("negative retention renders as: %q", got)

	if strings.HasPrefix(got, "-30m") {
		t.Fatalf("a negative ttl is echoed back verbatim as %q, so a typo'd "+
			"-log-ttl reads as a negative retention window rather than as rot "+
			"being off", got)
	}
	if !strings.Contains(got, "DISABLED") {
		t.Fatalf("a negative ttl does not say rot is disabled: %q", got)
	}
	if !strings.Contains(got, "-30m") {
		t.Fatalf("a negative ttl does not quote the offending value, so the "+
			"operator cannot see which flag value to fix: %q", got)
	}
	// Same consequence as the zero case, because the code takes the same branch.
	if !strings.Contains(strings.ToLower(got), "without bound") {
		t.Fatalf("a negative ttl does not state that the log grows without "+
			"bound: %q", got)
	}
}

// TestEnabledRetentionStatesWhatHappensToAnAgedMessage guards the direction
// that was already correct, so a fix for the disabled case cannot quietly turn
// a real policy into a bare duration.
func TestEnabledRetentionStatesWhatHappensToAnAgedMessage(t *testing.T) {
	got := RetentionText(DefaultLogTTL)
	t.Logf("default retention renders as: %q", got)

	if !strings.Contains(got, DefaultLogTTL.String()) {
		t.Fatalf("an enabled ttl is not quoted in its configured form: %q", got)
	}
	if !strings.Contains(got, "older than") {
		t.Fatalf("an enabled ttl does not state that a message older than it is "+
			"dropped: %q", got)
	}
	if strings.Contains(got, "DISABLED") {
		t.Fatalf("an enabled ttl is rendered as disabled: %q", got)
	}
}

// TestDistinctRenditionsAreNotEnough is a CONTROL, and it is deliberately one
// that stays green on the pre-fix rendering: "0s", "-30m0s" and "720h0m0s" are
// three different strings. Distinguishability was never the defect -- the
// defect was that all three described a policy that is not in force. If this
// arm ever goes red the three states have collapsed into one string, which is a
// different bug than the one being fixed here.
func TestDistinctRenditionsAreNotEnough(t *testing.T) {
	seen := map[string]string{}
	for _, ttl := range []time.Duration{0, -30 * time.Minute, DefaultLogTTL} {
		got := RetentionText(ttl)
		if prev, dup := seen[got]; dup {
			t.Fatalf("ttl %v and ttl %s render identically (%q); retention states "+
				"have collapsed", ttl, prev, got)
		}
		seen[got] = ttl.String()
	}
}
