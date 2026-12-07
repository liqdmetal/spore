package mailbox

import (
	"fmt"
	"time"
)

// THIS FILE EXISTS SO THE PRE-FIX OVERLAY CONTROLS STILL COMPILE.
//
// The retention guards materialise retention.go as it stood before a fix and run
// the whole package through `go test -overlay`. Every test file in the package
// is compiled in that run, so any symbol a guard references must exist on BOTH
// trees. The repository's own rule says a control that dies of a build error
// measured nothing -- and the first version of this fix put RetentionTextFor in
// retention.go, which the overlay reverts, so five pre-existing controls failed
// with `undefined: RetentionTextFor` instead of by value.
//
// RetentionTextFor therefore lives here, in a file no overlay replaces, while
// RetentionText stays in retention.go so the older controls keep measuring the
// older defect. Neither file has a duplicate definition on either tree.

// RetentionTextFor is RetentionText for a log whose RECLAIM setting is known.
//
// RETENTION HAD A FOURTH CONSEQUENCE AND THE ONE RENDERING NAMED THREE. A log
// line that is SHAPED like a sealed record but will not open under the key in
// force is neither a message nor garbage: Trim preserves it verbatim by
// default, because that shape cannot tell a rotated log key from a damaged
// record. Preserved means RETAINED FOR EVER -- there is no TTL that can ever
// touch it. That is unbounded retention on a mailbox whose whole promise is
// being compostable, and RetentionText did not mention the class at all.
//
// MEASURED 2026-12-15 at 68bbbbc, driving the real Trim over a log holding one
// live message and two sealed-shaped unopenable lines:
//
// | ttl   | reclaim | Reclaimed | Unreadable | shaped lines left |
// |-------|---------|-----------|------------|-------------------|
// | 720h  | false   | 0         | 2          | 2  (forever)      |
// | 720h  | true    | 2         | 2          | 0                 |
// | 0     | false   | 0         | 2          | 2  (forever)      |
// | 0     | true    | 2         | 2          | 0                 |
//
// and all four rows rendered the IDENTICAL RetentionText string, which mentions
// the class zero times. The disabled branches were worse than silent: they said
// "a pass still REMOVES corrupt line(s) that nothing could ever recover", which
// is true of garbage and FALSE of the sealed-shaped class -- the one corrupt
// class a default pass never removes.
//
// `reclaim` is the policy in force, so the surface can state which of the two
// different consequences an operator has actually armed: kept for ever, or
// destroyed at every pass. Mailbox.ReclaimsUnreadable exists to answer this and
// had NO production caller before this change -- the control existed, the
// announcement could not reach it.
func RetentionTextFor(ttl time.Duration, reclaim bool) string {
	policy := "; a line shaped like a sealed record that will not open under " +
		"the key in force is KEPT FOR EVER, so this log has no bound on those " +
		"bytes unless -reclaim-unreadable is set"
	if reclaim {
		policy = "; a line shaped like a sealed record that will not open under " +
			"the key in force is DESTROYED at every pass, because " +
			"-reclaim-unreadable is ON -- if the key was merely rotated, those " +
			"bytes are unrecoverable"
	}
	switch {
	case ttl > 0:
		// THE ENABLED BRANCH CARRIES THE SAME RESIDUE AS THE DISABLED ONES, and
		// that asymmetry is what this fixes. Both opt-out branches were taught to
		// say what a pass still destroys beside the age consequence; the branch
		// that is IN FORCE -- the one an ordinary operator runs -- said only "a
		// message older than this is dropped".
		//
		// MEASURED 2026-12-03 at 1f41cff, driving the real Trim at
		// DefaultLogTTL (720h) over a four-record log: one undated legacy
		// record, one stamped 200 days AHEAD, one stamped 400 days old, one
		// fresh.
		//
		//     RetentionText(720h) = "720h0m0s (a message older than this is
		//                            dropped)"
		//     TrimReport          kept 2, rotted 1, undated 1, future 1
		//     surviving           future, live
		//
		// Two of the four records are gone and one was REWRITTEN, so "a message
		// older than this is dropped" describes 1 of the 3 events. An undated
		// legacy record is destroyed under this policy (correct, and bar 4's own
		// stated residual) and a future-stamped record has its timestamp
		// replaced (also correct); neither is an age drop, and the surface that
		// announces the policy named neither.
		//
		// This is not pedantry on a log line. The operator reads this ONCE, at
		// startup, to decide whether the retention window they typed is the one
		// that is running. A policy that says "older than" while destroying
		// records whose age is unprovable understates what it removes from a
		// mailbox whose whole promise is being compostable.
		return fmt.Sprintf("%s (a message older than this is dropped; a legacy "+
			"record whose age cannot be proven is dropped rather than retained, "+
			"and a record stamped ahead of this machine's clock is re-stamped "+
			"so retention applies from now)%s", ttl, policy)
	case ttl == 0:
		return "DISABLED for AGE (ttl 0) — nothing in the message log ever rots for age and the log grows without bound. " +
			"A pass still REMOVES corrupt line(s) that are neither recoverable nor shaped like a sealed record, " +
			"and still SEALS surviving legacy plaintext, so a trim at this setting is not a no-op: it rewrites " +
			"the file and reports what it dropped" + policy
	default:
		return fmt.Sprintf("DISABLED for AGE (ttl %s is negative, which disables rot entirely rather than failing: "+
			"0 and any negative value mean the same thing) — nothing in the message log ever rots for age and the log "+
			"grows without bound. A pass still REMOVES corrupt line(s) that are neither recoverable nor shaped like a "+
			"sealed record, and still SEALS surviving legacy plaintext, so a trim at this setting is not a no-op: it "+
			"rewrites the file and reports what it dropped", ttl) + policy
	}
}
