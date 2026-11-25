package main

import (
	"fmt"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// trimAlertLine is the ONE decision about whether a rot pass is worth a log
// line, and the ONE rendering of it.
//
// The defect it exists to remove: both daemons trimmed on the reap cadence and
// reported the pass badly. The local mailbox printed a line ONLY when corrupt
// lines were found, so a trim that aged out every message in the log was
// indistinguishable from a trim with no work to do. The hosted daemon printed
// nothing at all unless the trim ERRORED -- so on the Model-B path, where an
// operator serves many mailboxes and never sees a user's device, a retention
// pass that destroyed a mailbox's whole history left no trace anywhere.
//
// mailbox.UndatedDropped documented itself as "a health signal for the daemon
// log: silence here must mean 'nothing undated', never 'we did not look'" and
// had zero production callers, so silence meant neither: it meant nobody asked.
//
// Taking the prefix and returning the line -- rather than logging inline in
// each goroutine -- is what makes the decision testable. A log call buried in a
// reaper closure can only be verified by reading it.
func trimAlertLine(prefix string, rep mailbox.TrimReport) string {
	if !rep.Lost() {
		return ""
	}
	return fmt.Sprintf("%s log trim %s", prefix, rep)
}
