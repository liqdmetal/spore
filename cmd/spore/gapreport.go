package main

import (
	"fmt"
	"time"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// gapReportLines renders a loss picture as operator-facing lines.
//
// It returns nil when there is nothing missing, so the caller can treat a nil
// result as "no news". Formatting lives here rather than inline in the receive
// loop so the wording is testable — an operator has to be able to tell
// "recoverable" from "gone" at a glance, and that distinction is exactly what
// this reports.
func gapReportLines(r ratchetwire.GapReport) []string {
	if r.Empty() {
		return nil
	}
	// The header counts pending and confirmed-lost messages, so it is emitted
	// only when there is at least one of either. A report whose only news is a
	// persistence failure or unswept expired keys would otherwise open with
	// "0 message(s) still recoverable, 0 confirmed lost", which reads as "no
	// loss" directly above a line saying loss exists.
	var out []string
	if len(r.Pending) > 0 || len(r.Lost) > 0 || r.LostTotal > 0 {
		out = append(out, fmt.Sprintf(
			"e2 gaps: %d message(s) still recoverable, %d confirmed lost",
			len(r.Pending), r.LostTotal))
	}
	// A persistence failure means confirmed loss is NOT in the ledger, so the
	// count above can be short. Silence here would publish a truncated picture
	// as a complete one.
	if r.LossPersistenceError != "" {
		out = append(out, fmt.Sprintf(
			"e2 gaps: confirmed loss could not be persisted (%s) - "+
				"the lost count is a LOWER BOUND",
			r.LossPersistenceError))
	}
	// Expired keys are loss this process has not classified yet: their deadline
	// passed while nothing swept them, so whether each is recoverable is
	// unknown, not zero.
	if r.ExpiredUnclassified > 0 {
		out = append(out, fmt.Sprintf(
			"e2 gaps: %d expired key(s) not yet classified as loss or recovery "+
				"(run `spore msg recv-e2` to sweep)",
			r.ExpiredUnclassified))
	}
	for _, g := range r.Pending {
		out = append(out, fmt.Sprintf("  missing n=%d chain=%x…%x deadline=%s",
			g.N, g.RatchetKey[:2], g.RatchetKey[len(g.RatchetKey)-2:], gapDeadline(g.Deadline)))
	}
	if r.LostTruncated {
		out = append(out, fmt.Sprintf("  (showing the first %d of %d lost)", len(r.Lost), r.LostTotal))
	}
	return out
}

// gapDeadline renders a gap's deadline, making the never-expiring case explicit
// instead of printing a year-zero timestamp.
func gapDeadline(d time.Time) string {
	if d.IsZero() {
		return "none (bounded by caps)"
	}
	return d.Format(time.RFC3339)
}
