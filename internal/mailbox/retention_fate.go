package mailbox

import (
	"net/http"
	"strconv"
	"time"
)

// THE RETENTION-FATE HEADER LIVES HERE, NOT IN http.go, AND THE REASON IS NOT
// STYLE. This package's negative controls run with an OVERLAY that reverts
// internal/mailbox/http.go to a pinned pre-fix blob and compiles the WHOLE
// package to run one guard by name. A symbol declared in an overlaid file is
// absent from the tree a control compiles against, so the control dies of
// `undefined: stateUndatedRetention` -- a build error that measures nothing,
// which is exactly how five earlier controls reported "the control failed to
// COMPILE". A symbol in a file no overlay reverts survives the revert; the
// reverted handleList simply does not call it, and an unreferenced function is
// legal Go.
//
// THIS FILE DELIBERATELY DEPENDS ON NOTHING DECLARED IN log.go OR http.go. That
// is the second half of the same trap: a second overlay reverts log.go to blob
// d5ec2aaf, which defines only the UNEXPORTED maxClockSkew and carries neither
// FutureStamped nor MaxClockSkew. A call to either from here would make every
// log.go control fail to compile as well. The undated half needs only
// msg.ReceivedAt, a field on the record itself, plus the standard library --
// both safe under every overlay in the tree. The FUTURE-STAMPED half is
// therefore not stated on this surface; it remains stated by futureStampNote on
// both CLI surfaces, where no overlay reaches, and it is the milder of the two
// anyway: a future stamp is RE-STAMPED with the body kept, while an undated
// record is DESTROYED.

// undatedMessagesHeader names, on a machine-readable surface, how many of the
// records in this response are on their way OUT of the log because their
// RECEIVED TIME was never recorded -- a different fact from a line the reader
// could not open, and one with a different remedy.
//
// THE DEFECT THIS REMOVES. `mailbox list` and `mailbox get` were both taught
// this: undatedRetentionNote states that a record with no recorded received
// time is DROPPED at the next rotation because no age test can cover it. The
// surface a PROGRAM reads -- a hosted client, a dashboard, another agent -- said
// nothing. MEASURED 2026-12-16 on DESKTOP-V52NF2O by driving the real handler
// over a log holding one delivered message beside one legacy line with no
// received_at:
//
//	GET /list -> status 200, X-Spore-Skipped-Lines absent, body holding BOTH
//	             records, the undated one reading as ordinary inbox mail
//
// So a client was handed, in a well-formed 200, a record the daemon's own trim
// has already decided to destroy. That is the same one-defect-two-surfaces shape
// as the skip headers next door, which is why this reuses their rule rather than
// inventing one.
//
// A HEADER, NOT A BODY CHANGE, for the same reason the skip headers are: the
// body is a bare JSON array of Message and every client in the wild decodes it
// into []Message. Wrapping it to carry a count would break all of them to report
// a fact about what is going to leave the array.
//
// ABSENT IS NOT ZERO. The header is set ONLY when the count is nonzero, so a
// clean mailbox sends no header at all and a client can tell "nothing undated"
// from "this server does not report". It names a COUNT and never a TTL: the
// retention actually in force belongs to another process (-log-ttl is not
// persisted to the data dir), so any number here would be a confident answer to
// a question this surface cannot see.
const undatedMessagesHeader = "X-Spore-Undated-Messages"

// undatedIn counts the records whose age cannot be proven because no received
// time was recorded, which is the population Trim drops.
//
// ONE FUNCTION for every surface that renders records, for the same reason
// undatedRetentionNote is one function: two surfaces stating one directory fact
// two ways is the two-parsers shape, and the day they disagree the operator
// believes whichever surface they happened to run.
func undatedIn(msgs []Message) int {
	undated := 0
	for _, msg := range msgs {
		if msg.ReceivedAt <= 0 {
			undated++
		}
	}
	return undated
}

// undatedRetentionHeader states WHETHER ROTATION IS IN FORCE for the mailbox
// that produced this response, because the count beside it does not say.
//
// THE DEFECT THIS REMOVES. undatedMessagesHeader was documented, in this file
// and in retention_fate.go's own comment above, as counting records "on their
// way OUT" and "scheduled for destruction". That is true only while age-based
// rot is switched on. `-log-ttl 0` disables rot entirely and is a documented
// opt-out, and Trim then drops NOTHING -- but the header was written from
// undatedIn(msgs) alone, which cannot see the policy.
//
// MEASURED 2026-12-13 through the real Handler() over a log holding one dated
// message and one undated legacy line, at each of the two policies:
//
//   -log-ttl 0        X-Spore-Undated-Messages: 1   Trim: undated_dropped=0
//                                                   ageRotOff=true kept=2
//   -log-ttl default   X-Spore-Undated-Messages: 1   Trim: undated_dropped=1
//                                                   ageRotOff=false kept=1
//
// So at the opt-out the daemon told a program "1 record is scheduled for
// destruction" and then retained both. A client that deletes its own copy on
// that signal loses mail the mailbox still holds, which is the destructive
// direction of the ABSENT-vs-ZERO collapse: a fact about the RECORDS was
// published as a fact about their FATE.
//
// A SEPARATE HEADER, NOT A CHANGED COUNT. The count IS true under every policy
// -- those records really do have no provable age -- so zeroing it would be a
// second lie. What was missing is the mode the count is read under.
//
// AND NOT A TTL. `mailbox list` opens its own Mailbox and cannot see another
// process's -log-ttl (mailboxcmd.go:1264), which is why undatedRetentionNote
// states both outcomes instead of naming one. THIS surface can see it: the
// daemon that writes these headers is the process that owns the mailbox, so
// m.logTTL here is the policy actually in force, not a default standing in for
// another process's flag.
const undatedRetentionHeader = "X-Spore-Undated-Retention"

// stateUndatedRetentionAt is stateUndatedRetention plus the policy the count is
// read under. ttl <= 0 is the documented opt-out: Trim keeps every record and
// the count must not read as a loss.
//
// THE TWO-ARGUMENT FORM IS KEPT, DELIBERATELY, AND NOT FOR COMPATIBILITY WITH
// CALLERS. This package's negative controls run with an OVERLAY that reverts
// internal/mailbox/http.go to a pinned pre-fix blob and compiles the WHOLE
// package to re-run one guard by name. Those blobs call
// stateUndatedRetention(w, msgs) with two arguments. Removing that signature
// would make every one of those controls die of `too many arguments` -- a
// build error that measures nothing, which is the failure mode
// retention_fate.go's header comment already records five times over. It stays
// as the pre-fix shape, and it reports WITHOUT the mode because that is exactly
// what the pre-fix handler did.
func stateUndatedRetention(w http.ResponseWriter, msgs []Message) {
	if n := undatedIn(msgs); n > 0 {
		w.Header().Set(undatedMessagesHeader, strconv.Itoa(n))
	}
}

// stateUndatedRetentionAt states the count AND whether rotation will act on it.
func stateUndatedRetentionAt(w http.ResponseWriter, msgs []Message, ttl time.Duration) {
	n := undatedIn(msgs)
	if n == 0 {
		return
	}
	w.Header().Set(undatedMessagesHeader, strconv.Itoa(n))
	if ttl <= 0 {
		w.Header().Set(undatedRetentionHeader, "off")
		return
	}
	w.Header().Set(undatedRetentionHeader, "on")
}
