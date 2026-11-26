package continuity

// The channel box has had a composter since it was written and no way to be
// watched: reaperLoop threw away the count Reap already computed, and the box
// printed no heartbeat, so a channel box whose composter died kept every line
// past its TTL with no other signal — while the continuity watchdog exists for
// exactly that failure on the other two daemons.
//
// These arms are the two-tree proof and they touch only symbols that exist on
// BOTH trees: ParseReapStatusLine and CheckReaper. Pre-fix, a
// "spore channel: reaper status:" line is simply not recognised, so the watchdog
// reports WatchdogNoHeartbeat for a box that is reaping fine. The channel
// package's own pins for ReapStats cannot participate (the symbol is new, so the
// package would fail to COMPILE pre-fix, and a compile error measures nothing).

import (
	"strings"
	"testing"
)

const channelBeat = "spore channel: reaper status: 14 passes, 3 lines composted total, last pass removed 2 at 10:48:49 (cadence 30s)"

// GUARD: the channel box's heartbeat is a heartbeat.
func TestChannelHeartbeatIsParsed(t *testing.T) {
	st, ok := ParseReapStatusLine(channelBeat)
	if !ok {
		t.Fatalf("the channel box's own heartbeat is not recognised as a heartbeat: %q", channelBeat)
	}
	if st.Source != "spore-channel" {
		t.Fatalf("Source=%q, want spore-channel (a watchdog pointed at the wrong log must be able to tell)", st.Source)
	}
	if st.Passes != 14 {
		t.Fatalf("Passes=%d, want 14", st.Passes)
	}
	if st.Removed != 3 {
		t.Fatalf("Removed=%d, want 3 (the box composted 3 lines)", st.Removed)
	}
	if st.Cadence != "30s" {
		t.Fatalf("Cadence=%q, want 30s", st.Cadence)
	}
}

// GUARD: a reaping channel box is not reported as having no heartbeat.
// This is the consequence an operator sees: WatchdogNoHeartbeat says "the node
// may be down", which is wrong about a box that is composting on schedule.
func TestAReapingChannelBoxIsNotReportedAsDead(t *testing.T) {
	st, ok := ParseReapStatusLine(channelBeat)
	if !ok {
		st = ReapStatus{} // pre-fix path: nothing parses, so nothing is reported
	}
	var status *ReapStatus
	if ok {
		status = &st
	}
	res := CheckReaper(status, nil, 0, 1000000)
	if res.Outcome == WatchdogNoHeartbeat {
		t.Fatalf("a channel box printing its heartbeat is reported as WatchdogNoHeartbeat (%q)", res.Detail)
	}
	if res.Outcome != WatchdogBaseline {
		t.Fatalf("Outcome=%v, want WatchdogBaseline on a fresh watch", res.Outcome)
	}
}

// GUARD: the frozen-reaper alert names what this daemon actually removes. A
// channel box composts LINES; calling them bodies is a report about a different
// daemon's state.
func TestFrozenChannelAlertNamesLinesNotBodies(t *testing.T) {
	st, ok := ParseReapStatusLine(channelBeat)
	if !ok {
		t.Fatalf("cannot reach the alert at all: the channel heartbeat does not parse")
	}
	mem := &ReapMemory{Passes: st.Passes, ObservedAt: 1000000 - 100}
	res := CheckReaper(&st, mem, 0, 1000000)
	if res.Outcome != WatchdogFrozenAlert {
		t.Fatalf("Outcome=%v, want WatchdogFrozenAlert (frozen past cadence 30s)", res.Outcome)
	}
	if strings.Contains(res.Detail, "bodies") {
		t.Fatalf("a channel box's frozen alert talks about bodies: %q", res.Detail)
	}
	if !strings.Contains(res.Detail, "lines") {
		t.Fatalf("a channel box's frozen alert does not say what it removes: %q", res.Detail)
	}
}

// --- controls: these must pass on BOTH trees ---

// The two existing daemons keep parsing exactly as before.
func TestControlExistingDaemonsStillParse(t *testing.T) {
	for _, tc := range []struct{ line, source string }{
		{"spore serve: reaper status: 14 passes, 3 bodies composted total, last pass removed 2 at 10:48:49 (cadence 2s)", "spore"},
		{"spore-peer serve: reaper status: 14 passes, 3 bodies composted total, last pass removed 2 at 10:48:49 (cadence 2s)", "spore-peer"},
	} {
		st, ok := ParseReapStatusLine(tc.line)
		if !ok || st.Source != tc.source || st.Passes != 14 || st.Removed != 3 {
			t.Fatalf("%s: ok=%v source=%q passes=%d removed=%d", tc.source, ok, st.Source, st.Passes, st.Removed)
		}
	}
}

// A line that is not a heartbeat still is not one.
func TestControlGarbageStillRejected(t *testing.T) {
	for _, line := range []string{
		"spore channel: listening on 127.0.0.1:19192",
		"channel box on :19192 (lines rot after 168h0m0s)",
		"",
	} {
		if st, ok := ParseReapStatusLine(line); ok {
			t.Fatalf("garbage accepted as a heartbeat: %q -> %+v", line, st)
		}
	}
}

// The never-completed-a-pass variant still parses on both trees.
func TestControlNeverRunVariantStillParses(t *testing.T) {
	st, ok := ParseReapStatusLine("spore serve: reaper status: 0 passes, no pass completed yet (cadence 10m0s)")
	if !ok || st.Passes != 0 || st.Removed != 0 || st.Cadence != "10m0s" {
		t.Fatalf("never-run variant: ok=%v %+v", ok, st)
	}
}
