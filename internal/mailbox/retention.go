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
func RetentionText(ttl time.Duration) string {
	switch {
	case ttl > 0:
		return fmt.Sprintf("%s (a message older than this is dropped)", ttl)
	case ttl == 0:
		return "DISABLED (ttl 0) — nothing in the message log ever rots and the log grows without bound"
	default:
		return fmt.Sprintf("DISABLED (ttl %s is negative, which disables rot entirely rather than failing: 0 and any negative value mean the same thing) — nothing in the message log ever rots and the log grows without bound", ttl)
	}
}
