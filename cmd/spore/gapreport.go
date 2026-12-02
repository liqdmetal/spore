package main

import (
	"fmt"
	"strings"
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

// messageGapsCheck renders one GapReport as a status check.
//
// The status HUD and the receive loop read the SAME report, and they disagreed
// about how many facts it carries. gapReportLines() emits a line for EVERY
// applicable loss condition; the status path was an if/else chain, so it named
// only the FIRST one that matched. MEASURED 2026-12-07 on a report holding both
// expired-unswept keys and pending gaps: gapReportLines() printed both, while
// status published "2 gap(s) exceeded their deadline..." and said nothing about
// the recoverable gaps waiting behind it -- so an operator watching the HUD saw
// expiry and not the recoverable messages, or with the branches swapped saw
// recoverable gaps and not that confirmed loss was unpersisted.
//
// Severity is the worst condition present, not the first one tested: an
// unpersisted loss makes every count a lower bound, so it outranks a warning
// even though it is checked last here.
func messageGapsCheck(gaps ratchetwire.GapReport) (status, detail, action string) {
	if gaps.LossPersistenceError != "" {
		return "error",
			fmt.Sprintf("Confirmed gaps could not be persisted: %s", gaps.LossPersistenceError),
			"Keep the active receiver output and repair the state-directory write failure before shutdown."
	}
	var parts []string
	var actions []string
	if gaps.ExpiredUnclassified > 0 {
		parts = append(parts, fmt.Sprintf(
			"%d gap(s) exceeded their deadline while the receiver was stopped; they are not yet classified as confirmed loss.",
			gaps.ExpiredUnclassified))
		actions = append(actions, "Start `spore msg recv-e2` to sweep expired skipped keys and record confirmed losses.")
	}
	if len(gaps.Pending) > 0 || gaps.LostTotal > 0 {
		parts = append(parts, fmt.Sprintf(
			"%d recoverable gap(s), %d confirmed lost message(s).",
			len(gaps.Pending), gaps.LostTotal))
		actions = append(actions, "Keep the receiver running until pending gaps arrive or expire; confirmed losses cannot be decrypted again.")
	}
	// LostTruncated means the persisted total SATURATED: LostTotal is a lower
	// bound, not a count. MEASURED 2026-12-09 on the pre-fix tree: a report with
	// LostTotal 4096 and LostTruncated true published "4096 confirmed lost
	// message(s)." as an exact figure, while gapReportLines() on the SAME report
	// printed "(showing the first 1 of 4096 lost)". Two consumers of one report
	// disagreeing about how many facts it carries is the exact defect this
	// function was introduced to fix; the persistence branch below already says
	// "the lost count is a LOWER BOUND" for its own cause, and a saturated cap is
	// the other way a published total stops being a total.
	if gaps.LostTruncated {
		parts = append(parts, fmt.Sprintf(
			"Confirmed loss is capped at %d recorded message(s) and the persisted total saturated, so the count above is a LOWER BOUND.",
			len(gaps.Lost)))
		actions = append(actions, "Treat the confirmed-loss count as a floor: these cannot be decrypted again, and the scale is unknown until the ledger is unbounded.")
	}
	switch len(parts) {
	case 0:
		return "ok", "No recoverable or confirmed E2 message gaps recorded.", ""
	case 1:
		return "warning", parts[0], actions[0]
	}
	return "warning", strings.Join(parts, " "), strings.Join(actions, " ")
}

// gapDeadline renders a gap's deadline, making the never-expiring case explicit
// instead of printing a year-zero timestamp.
func gapDeadline(d time.Time) string {
	if d.IsZero() {
		return "none (bounded by caps)"
	}
	return d.Format(time.RFC3339)
}
