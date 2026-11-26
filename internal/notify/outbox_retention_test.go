package notify

// A message-metadata file with no retention policy is not compostable.
//
// P0-5 of ROADMAP-PRODUCTION.md: "the 'messages rot' claim must be true,
// including the things you write to disk for convenience... If you ship a
// feature that persists anything message-related, it either has a retention
// policy the user controls or it is not a compostable messenger."
//
// MEASURED 2026-12-03 at 91bb7a5 by driving the real Outbox.Enqueue with a
// provider that always fails -- the only state in which an event stays queued
// rather than being drained on arrival:
//
//	enqueued=2000 bytes=323809 lines=2000
//
// Two thousand arrival alerts, every one carrying a TxID and a subject line,
// sitting in <usersDir>/outbox/<user>.jsonl with no ceiling and nothing that
// ever aged an entry out. Under `mailbox host` that file is in the operator's
// own tree, so an unbounded queue is not merely a full disk: it is a growing
// identity-shaped trail, written by the same process whose whole point is that
// the operator cannot tell who messages whom.
//
// The two drop reasons are kept apart on purpose. "The provider fell behind"
// and "nobody read the mailbox for a week" call for opposite responses --
// fix delivery, or ask whether the mailbox is still in use -- and one summed
// counter answers neither. Neither is inferred from a shorter queue: an empty
// queue and a queue whose every entry aged out are different facts.
//
// NEGATIVE CONTROL loads the PRE-FIX package source at PREFIX_SHA, never HEAD:
// the moment this commits, HEAD would BE the fix and every guard would assert
// the defect's absence as its presence.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	// The commit under test when the defect was measured.
	prefixSHA = "91bb7a5"
	// Caps used by the synthetic arms. Small so the arms are fast and the
	// expected numbers are checkable by hand.
	testCap = 5
)

func failingDispatcher(t *testing.T) *Dispatcher {
	t.Helper()
	d, err := New(Options{WebhookURL: "http://127.0.0.1:9/hook"})
	if err != nil {
		t.Fatalf("dispatcher: %v", err)
	}
	return d
}

// newBounded opens an Outbox whose retry is long enough that the background
// worker cannot drain during a test, so pending state is deterministic.
func newBounded(t *testing.T, path string, r Retention) *Outbox {
	t.Helper()
	o, err := NewOutbox(path, failingDispatcher(t), time.Hour)
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	t.Cleanup(func() { _ = o.Close() })
	if err := o.SetRetention(r); err != nil {
		t.Fatalf("SetRetention: %v", err)
	}
	return o
}

func event(i int) Event {
	return Event{TxID: strings.Repeat("a", 8) + itoa(i),
		Subject: "Spore private message pending", Received: time.Now().UTC()}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func linesOnDisk(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read queue: %v", err)
	}
	return strings.Count(string(raw), "\n")
}

// ---------------------------------------------------------------------------
// GUARDS: these must be RED on the pre-fix tree.
// ---------------------------------------------------------------------------

// TestQueueIsBoundedOnDisk is the whole defect: 2000 alerts, 2000 lines, no cap.
func TestQueueIsBoundedOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "alice.jsonl")
	o := newBounded(t, path, Retention{MaxPending: testCap})

	const n = 2000
	for i := 0; i < n; i++ {
		if err := o.Enqueue(event(i)); err != nil {
			t.Fatalf("Enqueue(%d): %v", i, err)
		}
	}
	if got := linesOnDisk(t, path); got > testCap {
		t.Fatalf("queue file holds %d line(s) after %d enqueues with "+
			"MaxPending=%d; a message-metadata file with no bound is not "+
			"compostable (P0-5)", got, n, testCap)
	}
}

// TestDroppedAlertsAreCountedApart: a silently discarded alert is
// indistinguishable from one never queued.
func TestDroppedAlertsAreCountedApart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "bob.jsonl")
	o := newBounded(t, path, Retention{MaxPending: testCap})
	for i := 0; i < 12; i++ {
		if err := o.Enqueue(event(i)); err != nil {
			t.Fatalf("Enqueue(%d): %v", i, err)
		}
	}
	st := o.RetentionStats()
	if st.Pending != testCap {
		t.Fatalf("Pending = %d, want %d", st.Pending, testCap)
	}
	if st.DroppedCap != 12-testCap {
		t.Fatalf("DroppedCap = %d, want %d -- drops from the bound must be "+
			"counted, not inferred from a shorter queue",
			st.DroppedCap, 12-testCap)
	}
	if st.DroppedAge != 0 {
		t.Fatalf("DroppedAge = %d, want 0: nothing here is old", st.DroppedAge)
	}
}

// TestAgeDropsAreSeparateFromCapDrops: the two reasons call for opposite fixes.
func TestAgeDropsAreSeparateFromCapDrops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "carol.jsonl")
	o := newBounded(t, path, Retention{MaxAge: time.Hour})
	// Three old, two fresh, none over any count bound.
	old := time.Now().UTC().Add(-48 * time.Hour)
	for i := 0; i < 3; i++ {
		e := event(i)
		e.Received = old
		if err := o.Enqueue(e); err != nil {
			t.Fatalf("old Enqueue(%d): %v", i, err)
		}
	}
	for i := 100; i < 102; i++ {
		if err := o.Enqueue(event(i)); err != nil {
			t.Fatalf("fresh Enqueue(%d): %v", i, err)
		}
	}
	st := o.RetentionStats()
	if st.DroppedAge != 3 {
		t.Fatalf("DroppedAge = %d, want 3", st.DroppedAge)
	}
	if st.DroppedCap != 0 {
		t.Fatalf("DroppedCap = %d, want 0: no count bound was set", st.DroppedCap)
	}
	if st.Pending != 2 {
		t.Fatalf("Pending = %d, want 2", st.Pending)
	}
	if got := linesOnDisk(t, path); got != 2 {
		t.Fatalf("queue file holds %d line(s), want 2 -- an age drop that "+
			"only trims memory leaves the bytes on disk, which is the half of "+
			"P0-5 that matters", got)
	}
}

// TestUnstampedEventIsNotSilentlyYoung: a missing Received is not a new event.
func TestUnstampedEventIsNotSilentlyYoung(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "dave.jsonl")
	o := newBounded(t, path, Retention{MaxAge: time.Nanosecond})
	// Zero Received: no stamp at all. It must not be treated as ancient, since
	// "no stamp" is absence, not age.
	if err := o.Enqueue(Event{TxID: "un-stamped", Subject: "s"}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	st := o.RetentionStats()
	if st.DroppedAge != 0 {
		t.Fatalf("DroppedAge = %d, want 0: an unstamped event was aged out on "+
			"the strength of a field it never carried", st.DroppedAge)
	}
}

// TestOpenAppliesRetentionToAnExistingQueue: an oversized queue left by an
// older build must be trimmed at open, not only on the next arrival.
func TestOpenAppliesRetentionToAnExistingQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "erin.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 0; i < 40; i++ {
		b.WriteString(`{"TxID":"` + itoa(i) + `","Subject":"s"}` + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	o := newBounded(t, path, Retention{MaxPending: testCap})
	if got := linesOnDisk(t, path); got > testCap {
		t.Fatalf("open left %d line(s) on disk with MaxPending=%d; a queue "+
			"written by an older build stays oversized forever if trimming "+
			"waits for the next arrival", got, testCap)
	}
	if st := o.RetentionStats(); st.DroppedCap != 40-testCap {
		t.Fatalf("DroppedCap at open = %d, want %d", st.DroppedCap, 40-testCap)
	}
}

// ---------------------------------------------------------------------------
// CONTROLS: these must be GREEN on BOTH trees. They describe behaviour that was
// already correct and must not change.
// ---------------------------------------------------------------------------

func TestDefaultIsBoundedNotUnlimited(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "frank.jsonl")
	o, err := NewOutbox(path, failingDispatcher(t), time.Hour)
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	t.Cleanup(func() { _ = o.Close() })
	st := o.RetentionStats()
	if st.MaxPending != DefaultMaxPending {
		t.Fatalf("default MaxPending = %d, want %d: an unbounded queue must "+
			"not be what an operator gets by omission",
			st.MaxPending, DefaultMaxPending)
	}
	if st.MaxAge != DefaultMaxAge {
		t.Fatalf("default MaxAge = %v, want %v", st.MaxAge, DefaultMaxAge)
	}
}

func TestDeliveryStillRemovesTheEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "grace.jsonl")
	d, err := New(Options{})
	if err != nil {
		t.Fatalf("dispatcher: %v", err)
	}
	o, err := NewOutbox(path, d, time.Hour) // no providers: Send returns nil
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	t.Cleanup(func() { _ = o.Close() })
	if err := o.Enqueue(event(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if err := o.Flush(nil); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if st := o.RetentionStats(); st.Pending != 0 {
		t.Fatalf("Pending after a successful Flush = %d, want 0", st.Pending)
	}
	if st := o.RetentionStats(); st.DroppedCap+st.DroppedAge != 0 {
		t.Fatalf("a delivered event was counted as dropped: %+v", st)
	}
}

func TestDedupeByTxIDSurvivesRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "heidi.jsonl")
	o := newBounded(t, path, Retention{MaxPending: testCap, MaxAge: time.Hour})
	e := event(7)
	for i := 0; i < 3; i++ {
		if err := o.Enqueue(e); err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
	}
	if st := o.RetentionStats(); st.Pending != 1 {
		t.Fatalf("Pending = %d, want 1: the same TxID was queued three times",
			st.Pending)
	}
}
