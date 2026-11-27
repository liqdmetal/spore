package mailbox

// Arms that name the NEW TrimReport field, kept in their own file so the
// negative control can stub this file out on the pre-fix tree.
//
// The separation is load-bearing, not tidiness. When these assertions lived in
// future_stamp_retention_test.go, the control's pre-fix run died with
// "rep.Future undefined ... build failed": a failure by ABSENCE, which proves
// nothing about the pre-fix behaviour and is exactly the shape the control is
// written to reject. Here they cost the control one stub file and the guard in
// the other file stays buildable on both trees.

import (
	"strings"
	"testing"
	"time"
)

func TestTheRepairIsCountedAndNamed(t *testing.T) {
	l := futureLog(t)
	now := time.Now()
	if err := l.Add(futureMsg("f", now.Add(48*time.Hour).Unix())); err != nil {
		t.Fatalf("Add: %v", err)
	}
	rep, err := l.Trim(now, DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if rep.Future != 1 {
		t.Fatalf("Trim repaired %d record(s), want 1: %s", rep.Future, rep)
	}
	if rep.Rotted != 0 {
		t.Fatalf("a repaired record was counted as rotted: %s", rep)
	}
	if !rep.Repaired() {
		t.Fatalf("Repaired() false on a pass that rewrote a stamp: %s", rep)
	}
	if rep.Lost() {
		t.Fatalf("nothing was destroyed, but the pass reports a loss: %s", rep)
	}
	if line := rep.String(); !strings.Contains(line, "future") {
		t.Fatalf("the trim rendering does not name the repair, so an operator "+
			"cannot see a timestamp was rewritten: %q", line)
	}
}

func TestTheRepairSurvivesTheNextTrim(t *testing.T) {
	// The repaired stamp must make the record rotable on the ordinary
	// schedule, not merely place it slightly closer to the cut. Two TTL-lengths
	// later it must be gone by AGE, counted as rotted and not as a second
	// repair -- otherwise the fix moved the horizon instead of restoring it.
	l := futureLog(t)
	now := time.Now()
	if err := l.Add(futureMsg("f", now.Add(50*365*24*time.Hour).Unix())); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, err := l.Trim(now, DefaultLogTTL); err != nil {
		t.Fatalf("first Trim: %v", err)
	}
	rep, err := l.Trim(now.Add(2*DefaultLogTTL), DefaultLogTTL)
	if err != nil {
		t.Fatalf("second Trim: %v", err)
	}
	if rep.Rotted != 1 || rep.Kept != 0 {
		t.Fatalf("a repaired record did not rot on schedule afterwards: %s", rep)
	}
	if rep.Future != 0 {
		t.Fatalf("the second pass repaired again, so the stamp never took: %s", rep)
	}
}

func TestARepairedRecordKeepsItsContent(t *testing.T) {
	// A re-stamp must touch the timestamp and nothing else: the body, txid and
	// sender are the user's mail, not bookkeeping.
	l := futureLog(t)
	now := time.Now()
	msg := futureMsg("keep-me", now.Add(90*24*time.Hour).Unix())
	msg.Sender = "alice"
	msg.Text = "the actual message body"
	if err := l.Add(msg); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, err := l.Trim(now, DefaultLogTTL); err != nil {
		t.Fatalf("Trim: %v", err)
	}
	got, ok := survivor(l, "keep-me")
	if !ok {
		t.Fatal("the repaired record was lost")
	}
	if got.Text != msg.Text || got.Sender != msg.Sender || got.Kind != msg.Kind {
		t.Fatalf("a repair rewrote more than the timestamp: %+v", got)
	}
	if got.ReceivedAt > now.Unix() {
		t.Fatalf("the repair left the stamp ahead of the trim clock: %d",
			got.ReceivedAt)
	}
}
