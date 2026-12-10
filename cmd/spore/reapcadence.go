package main

import (
	"fmt"
	"time"
)

// THE REAP CADENCE COULD NOT BE ZERO, AND NOTHING SAID SO.
//
// MEASURED 2026-12-10 on DESKTOP-V52NF2O, driving a binary built from 0a998c2,
// one throwaway dir per case:
//
//	mailbox run  -reap 0s -> "mailbox: serving on http://127.0.0.1:19292" THEN
//	                         panic: non-positive interval for NewTicker
//	relay run    -reap 0s -> "relay: serving on http://127.0.0.1:0" THEN the same
//	mailbox host -reap 0s -> "mailbox host: serving 1 user(s) on .../u/<name>/"
//	                         THEN the same
//	daemon       -reap 0s -> the same panic, raised one level lower inside
//	                         store.NewServer (internal/store/httpserver.go:27)
//
// FOUR SITES, ONE BUG, AND THE PARTS THAT MATTER ARE THE ORDER AND THE SILENCE.
//
// The order: every one of them announced its listener on stdout FIRST and died
// AFTER. Under a supervisor that reads as a daemon that starts and instantly
// restarts, with the cause buried in a goroutine stack trace; an operator
// asking "is it up?" is told yes and then gets a crash loop. The one line that
// would explain it is the one line that never printed.
//
// The silence: -reap is documented at each site as "expired-body reaper
// interval" and says nothing about 0, so the flag's own help cannot tell an
// operator that the value is unusable. `spore serve` DOES document its switch
// -- "-reap-every ... 0 disables background composting" -- which is exactly why
// an off-switch exists where it was designed in and never appeared here.
//
// WHY REFUSE RATHER THAN READ 0 AS "OFF". On the two mailbox surfaces that
// ticker is not only a body reaper: the same goroutine calls TrimLog, the
// message-log retention pass. A 0 that quietly stopped the ticker would leave
// messages.log growing without bound, falsifying the roadmap's P0-5 claim ("the
// 'messages rot' claim must be true, including the things you write to disk for
// convenience") by a flag value -- and falsifying it SILENTLY, because the
// daemon's own retention line would go on describing a 720h window that nothing
// was enforcing. Refusing fails closed and names the consequence; inventing an
// off mode for a flag documented as an interval would be a second undocumented
// behaviour change, which is the defect class this file exists to remove.
//
// ONE HELPER, CALLED BY EVERY SITE, so the four cannot drift apart again. The
// consequence differs per site (retention on the mailboxes, forwarding index and
// orphaned bodies on the relay) and is passed in rather than hardcoded, because
// a single sentence describing the wrong daemon is the same defect one layer up.
func checkReapCadence(every time.Duration, where, consequence string) error {
	if every > 0 {
		return nil
	}
	return fmt.Errorf("%s: -reap must be a positive duration (got %s); %s",
		where, every, consequence)
}
