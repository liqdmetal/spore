package mailbox

import (
	"fmt"
	"time"
)

// RetentionText is the ONE rendering of the message log's retention policy. It
// states the CONSEQUENCE, not only the configured duration.
//
// The defect it exists to remove: both daemons echoed the raw flag back to the
// operator.
//
//	mailbox run   -> "mailbox: message log is ENCRYPTED; retention 0s"
//	mailbox host  -> "... log retention 0s, auto-burn=false"
//
// A DISABLED policy therefore printed as a ZERO-LENGTH retention window, which
// is the opposite of what it does. Both commands document ttl <= 0 as "0
// disables trimming", and Trim drops on age only inside `if ttl > 0` -- so with
// ttl <= 0 nothing is dropped for age and nothing is counted. Retention is OFF,
// not zero: the log grows without bound and no message ever rots.
//
// That matters beyond wording. Roadmap P0-5 says a feature that persists
// anything message-related "either has a retention policy the user controls or
// it is not a compostable messenger", and the honest limit is that indefinite
// retention must be EXPLICIT. "retention 0s" states the inverse of the fact on
// the one surface that announces the policy: it tells the operator the mailbox
// forgets everything immediately while it in fact forgets nothing.
//
// A negative value renders the same way because Trim treats it identically, so
// a typo'd -log-ttl disables rot silently instead of failing. It is named as a
// mistake rather than echoed back as a negative window.
// A NEGATIVE VALUE OR ZERO DISABLES AGE-BASED ROT, AND THAT IS ALL IT DISABLES.
//
// This sentence used to read "0 and any negative value mean the same thing --
// nothing in the message log ever rots and the log grows without bound", and
// the docstring on Trim made the stronger claim that with ttl <= 0 "nothing is
// dropped or counted". MEASURED 2026-12-14 at d334c82, driving the real Trim at
// ttl 0, 0s and -1h over a log holding one live message, one garbage line and
// one legacy plaintext line:
//
//	TrimReport   kept 2, corrupt 1, dropped 1, reencrypted 1
//	Lost()       true
//	bytes        277 -> 318
//	garbage line present before/after   true -> false
//	plaintext present before/after      true -> false
//
// So a pass at the opt-out setting DESTROYED an unrecoverable line and stripped
// recoverable plaintext from the disk, and said so -- correctly -- while the
// surface announcing the policy told the operator nothing ever happens.
// Dropping a garbage line is right in itself (nothing could have recovered it,
// which is what makes it garbage) and re-sealing plaintext is the migration the
// compost model wants. What is not right is an announcement that lets an
// operator read "zero-length window" or "nothing happens" into a setting whose
// passes still rewrite the file. The consequence stated here is about AGE; the
// residue is stated beside it.
func RetentionText(ttl time.Duration) string {
	switch {
	case ttl > 0:
		return fmt.Sprintf("%s (a message older than this is dropped)", ttl)
	case ttl == 0:
		return "DISABLED for AGE (ttl 0) — nothing in the message log ever rots for age and the log grows without bound. " +
			"A pass still REMOVES corrupt line(s) that nothing could ever recover and still SEALS surviving " +
			"legacy plaintext, so a trim at this setting is not a no-op: it rewrites the file and reports what it dropped"
	default:
		return fmt.Sprintf("DISABLED for AGE (ttl %s is negative, which disables rot entirely rather than failing: "+
			"0 and any negative value mean the same thing) — nothing in the message log ever rots for age and the log "+
			"grows without bound. A pass still REMOVES corrupt line(s) that nothing could ever recover and still SEALS "+
			"surviving legacy plaintext, so a trim at this setting is not a no-op: it rewrites the file and "+
			"reports what it dropped", ttl)
	}
}
