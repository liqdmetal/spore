package main

import (
	"fmt"
	"time"
)

// retentionInForce renders a retention value as the box will ENFORCE it, saying
// so when the value in force is not the value that was asked for.
//
// WHY THIS EXISTS
// ---------------
// MEASURED 2026-12-10 on DESKTOP-V52NF2O by driving channel.NewBox directly:
//
//	requested=0s        enforced(b.cfg)=15m0s      coerced
//	requested=-1h0m0s   enforced(b.cfg)=15m0s      coerced
//	requested=15m0s     enforced(b.cfg)=15m0s
//	requested=168h0m0s  enforced(b.cfg)=168h0m0s
//
// NewBox replaces any LineTTL <= 0 with 15 minutes and any PresenceTTL <= 0
// with 1 minute. So "never rot" is NOT expressible on the channel surface --
// and the same-looking mailbox flag, -log-ttl, DOES accept 0 as "keep for
// ever". Both announce lines printed the REQUESTED value:
//
//	log.Printf("channel box on %s (lines rot after %s; presence %s)", ...)
//
// so `spore channel -linettl 0` announced "lines rot after 0s" while the box
// rotted them after 15 minutes. That is a retention surface stating a policy
// that is not in force, on the one feature whose entire claim is that lines
// compost on a stated schedule (roadmap P0-5, audit H5) -- and the direction is
// the dangerous one: 0s reads as "keep nothing", while the box keeps for 15
// minutes.
//
// The flag name is passed in rather than inferred, because the caller is the
// only thing that knows which knob produced the value, and a message that
// guesses at its own origin is the class of error this whole file exists to
// avoid.
//
// A duration that was honoured renders EXACTLY as it did before -- no "(...)"
// suffix, no extra words -- so every existing reader of this line, including a
// human grepping a log, sees byte-identical output for the shipped defaults.
func retentionInForce(flagName string, requested, enforced time.Duration) string {
	if requested == enforced {
		return enforced.String()
	}
	// NOT expressible on this surface: say both numbers and which way the
	// difference goes, so an operator reading `-linettl 0` learns that the
	// knob did not do what it says rather than inferring it from silence.
	return fmt.Sprintf("%s (requested %s was refused by -%s: this surface cannot "+
		"serve that, so the box enforces %s; the mailbox surfaces' -log-ttl "+
		"does accept 0 as 'keep for ever', which is why the two are easy to "+
		"confuse)", enforced, requested, flagName, enforced)
}
