package main

import (
	"fmt"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// futureStampNote states what a receipt stamped AHEAD of this machine's clock
// means, because both display surfaces used to print such a record as ordinary
// inbox mail.
//
// THE DEFECT THIS REMOVES. MessageLog.Trim already knows the bound: a record
// stamped further ahead than MaxClockSkew has an age test that can never fire,
// so it would be retained for ever, and Trim re-stamps it to the trim time (see
// TrimReport.Future). That repair is correct and it was stated NOWHERE the
// recipient looks. MEASURED 2026-12-16 at 46fc7ac, printing receivedStamp for a
// record stamped a century ahead:
//
//	receivedStamp(future) = "2126-11-10 03:04"
//	receivedStamp(now)    = "2026-12-04 03:04"
//
// -- an ordinary date. So the one record whose timestamp is known not to be
// true read exactly like a normal one, in `mailbox list` and `mailbox get`
// alike, and the fact that a rotation was going to rewrite its stamp arrived
// only after the rewrite (or never, if no daemon trim ran).
//
// WHY IT LIVES IN THIS FILE AND NOT IN mailboxcmd.go. The overlay control in
// cmd/spore/refusal_total_excludes_unknown_causes_test.go swaps
// cmd/spore/mailboxcmd.go for a pinned PRE-FIX blob and compiles the package
// under it. A symbol the fixed tree needs but that lives in the overlaid file
// disappears when the overlay is applied, so the control dies of
// `undefined: futureStampNote` -- a build error that measures nothing. This is
// the Go-overlay trap recorded in the ops notes; the repair is to place the
// symbol in a file no overlay reverts.
//
// WHAT IT DOES NOT SAY. It does not name a TTL, for the same reason
// undatedRetentionNote does not: this surface's own -log-ttl is a default and a
// daemon applies another process's, so any number here would be a confident
// answer to a question this process cannot see. It names the bound it CAN read
// (the clock skew), what will happen to the stamp, and that the body is kept.
func futureStampNote(n int) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf(
		"%d of the message(s) above %s a received-time that is AHEAD of this "+
			"machine's clock by more than %s, so %s age cannot be proven and no "+
			"retention window can ever expire %s as stamped. The next rotation "+
			"RE-STAMPS %s to the trim time (the body is kept, only the timestamp "+
			"is replaced), and until that happens the date shown above is not the "+
			"true receipt time.\n",
		n, plural(n, "carries", "carry"), mailbox.MaxClockSkew,
		plural(n, "its", "their"), plural(n, "it", "them"),
		plural(n, "it", "them"))
}
