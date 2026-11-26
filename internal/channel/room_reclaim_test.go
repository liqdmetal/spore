package channel

import (
	"testing"
	"time"
)

// WHY THIS FILE EXISTS
//
// MaxRooms was documented as a cap on how many channels the box will keep. It
// was in fact a latch on the HIGH-WATER COUNT of distinct channel names ever
// posted to, because nothing ever released a room:
//
//   - pruneLocked empties a room's lines past LineTTL,
//   - Reap deletes a room's stale presence entries,
//   - and the room itself stayed in b.channels forever.
//
// So len(b.channels) only ever grew. MEASURED before the fix, MaxRooms=2: post
// "#a", post "#b", let every line expire, Reap reports "reaped 2 lines", both
// rooms have 0 lines and 0 presence — and POST "#c" still answered
// "channel: room limit (2) exceeded — no new rooms". Waiting cannot clear that.
// An unauthenticated client posting one line to 256 distinct channel names once
// bricked the box permanently against every future channel, which is the
// opposite of what a DoS cap is for.
//
// The fix releases a room that holds nothing, and preserves its sequence
// high-water mark in a BOUNDED table so releasing the room does not strand a
// client that is holding a cursor from the room's earlier incarnation.

// preFixReap is the Reap body from before the fix, reproduced exactly: it
// prunes lines and presence and never releases a room. It returns the number
// of lines removed, same as the real one.
//
// This is the negative control. It is not a paraphrase of the old code and it
// does not need an older commit to be checked out — it runs on THIS tree, so the
// contrast below is measured twice in one binary.
func preFixReap(b *Box, now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, r := range b.channels {
		n += r.pruneLocked(now, b.cfg)
		cut := now.Add(-b.cfg.PresenceTTL).UnixMilli()
		for addr, ts := range r.presence {
			if ts < cut {
				delete(r.presence, addr)
			}
		}
	}
	return n
}

func newTestBox(t *testing.T, cfg BoxConfig) *Box {
	t.Helper()
	b := NewBox(cfg)
	t.Cleanup(b.Stop)
	return b
}

// ---- the defect: the pre-fix composter bricks the box ----

func TestPreFixReapBricksTheBoxPermanently(t *testing.T) {
	// The control. This arm PASSES when the old behaviour bricks, which is what
	// makes the guard below meaningful: if the old body ever stopped bricking,
	// this file would not be describing the defect it claims to fix.
	b := newTestBox(t, BoxConfig{MaxRooms: 2, LineTTL: time.Millisecond})

	if _, err := b.Post("#a", "x", false, []byte("m")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Post("#b", "x", false, []byte("m")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)

	later := time.Now().Add(time.Hour)
	if removed := preFixReap(b, later); removed != 2 {
		t.Fatalf("pre-fix reap removed %d lines, want 2: the control is not "+
			"driving the rooms empty", removed)
	}
	for _, ch := range []string{"#a", "#b"} {
		r := b.existingRoom(ch)
		if r == nil {
			t.Fatalf("%s was released by the pre-fix body, so this control no "+
				"longer reproduces the defect", ch)
		}
		if len(r.lines) != 0 || len(r.presence) != 0 {
			t.Fatalf("%s is not empty (%d lines, %d presence): the control has "+
				"nothing to brick on", ch, len(r.lines), len(r.presence))
		}
	}
	if _, err := b.Post("#c", "x", false, []byte("m")); err == nil {
		t.Fatal("the pre-fix composter ACCEPTED a new room after every room " +
			"emptied, so it did not have the defect this file fixes")
	}
}

// ---- the guard: the real composter releases what serves nobody ----

func TestReapReleasesAnEmptyRoomAndFreesItsSlot(t *testing.T) {
	b := newTestBox(t, BoxConfig{MaxRooms: 2, LineTTL: time.Millisecond})

	if _, err := b.Post("#a", "x", false, []byte("m")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Post("#b", "x", false, []byte("m")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Post("#c", "x", false, []byte("m")); err == nil {
		t.Fatal("room cap did not refuse a third room while two hold lines")
	}
	time.Sleep(5 * time.Millisecond)

	b.Reap(time.Now().Add(time.Hour))

	for _, ch := range []string{"#a", "#b"} {
		if r := b.existingRoom(ch); r != nil {
			t.Fatalf("%s still holds a room slot after every line and its "+
				"presence expired: the room map is append-only again", ch)
		}
	}
	if _, err := b.Post("#c", "x", false, []byte("m")); err != nil {
		t.Fatalf("every room emptied yet the box still refuses a new one, so "+
			"MaxRooms is a permanent brick: %v", err)
	}
}

func TestReclaimedRoomCountIsReported(t *testing.T) {
	// A release that nothing can see is a release an operator cannot audit.
	// Passes advance in every pass, so a frozen counter is the dead-reaper
	// signal; Reclaimed is counted separately from Removed because a pass can
	// release rooms while removing no lines.
	b := newTestBox(t, BoxConfig{MaxRooms: 4, LineTTL: time.Millisecond})

	if _, err := b.Post("#a", "x", false, []byte("m")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)

	before := b.ReapStats()
	b.Reap(time.Now().Add(time.Hour))
	after := b.ReapStats()

	if after.Reclaimed != before.Reclaimed+1 {
		t.Fatalf("reclaimed went %d -> %d, want +1 for one emptied room",
			before.Reclaimed, after.Reclaimed)
	}
	if after.LastReclaimed != 1 {
		t.Fatalf("LastReclaimed = %d, want 1", after.LastReclaimed)
	}
}

// ---- controls: reclamation must not release a room that is in use ----

func TestControlARoomWithLiveLinesIsNotReleased(t *testing.T) {
	b := newTestBox(t, BoxConfig{MaxRooms: 2, LineTTL: time.Hour})

	if _, err := b.Post("#a", "x", false, []byte("m")); err != nil {
		t.Fatal(err)
	}
	b.Reap(time.Now())
	if b.existingRoom("#a") == nil {
		t.Fatal("a room holding a live line was released")
	}
	if got := len(b.Poll("#a", 0)); got != 1 {
		t.Fatalf("the live line is gone: %d lines", got)
	}
}

func TestControlARoomWithLivePresenceIsNotReleased(t *testing.T) {
	// A channel someone is sitting in has no lines but is plainly in use.
	// Releasing it would drop them from the room they are heartbeating into.
	b := newTestBox(t, BoxConfig{MaxRooms: 2, PresenceTTL: time.Hour})

	b.Heartbeat("#a", "peer-1")
	b.Reap(time.Now())

	if b.existingRoom("#a") == nil {
		t.Fatal("a room with a live member was released")
	}
	if got := b.Online("#a"); len(got) != 1 || got[0] != "peer-1" {
		t.Fatalf("the live member was dropped: %v", got)
	}
}

func TestControlStalePresenceIsReleasedWithTheRoom(t *testing.T) {
	b := newTestBox(t, BoxConfig{MaxRooms: 2, PresenceTTL: time.Millisecond})

	b.Heartbeat("#a", "peer-1")
	time.Sleep(5 * time.Millisecond)
	b.Reap(time.Now())

	if b.existingRoom("#a") != nil {
		t.Fatal("a room whose only member stopped heartbeating was not " +
			"released, so presence keeps a room alive forever")
	}
}

// ---- the sequence floor: releasing must not strand a cursor ----

func TestAClientCursorSurvivesRoomReclamation(t *testing.T) {
	// The subtle half. A room that is reclaimed and recreated must not restart
	// its sequence at 1: a client polling after=N would then be handed lines
	// with seq values it has already passed, so the room would look silent to
	// that client while looking healthy to everyone else. Restarting the
	// sequence would turn a liveness fix into a silent message-loss bug.
	b := newTestBox(t, BoxConfig{MaxRooms: 2, LineTTL: time.Millisecond})

	first, err := b.Post("#a", "x", false, []byte("m1"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.Post("#a", "x", false, []byte("m2"))
	if err != nil {
		t.Fatal(err)
	}
	cursor := second.Seq

	time.Sleep(5 * time.Millisecond)
	b.Reap(time.Now().Add(time.Hour))
	if b.existingRoom("#a") != nil {
		t.Fatal("room was not reclaimed, so this arm cannot test the floor")
	}

	recreated, err := b.Post("#a", "x", false, []byte("m3"))
	if err != nil {
		t.Fatal(err)
	}
	if recreated.Seq <= cursor {
		t.Fatalf("recreated room restarted at seq %d (first room reached %d); "+
			"a client holding cursor %d is now blind to this room: got %d",
			first.Seq, cursor, cursor, recreated.Seq)
	}
	if got := len(b.Poll("#a", cursor)); got != 1 {
		t.Fatalf("a client polling after its cursor saw %d new lines, want 1", got)
	}
}

func TestTheSequenceFloorTableIsBounded(t *testing.T) {
	// Preserving every reclaimed channel's floor forever would be the same
	// unbounded memory the room cap exists to prevent, one field over: an
	// attacker cycling one-line channels would grow the table without limit
	// while never exceeding MaxRooms live.
	const maxRooms = 4
	b := newTestBox(t, BoxConfig{MaxRooms: maxRooms, LineTTL: time.Millisecond})

	for i := 0; i < 40; i++ {
		ch := "#cycle-" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		if _, err := b.Post(ch, "x", false, []byte("m")); err != nil {
			continue // cap refuses; the point is the floor table, not the cap
		}
		time.Sleep(time.Millisecond)
		b.Reap(time.Now().Add(time.Hour))
	}

	b.mu.Lock()
	floors, order := len(b.seqFloor), len(b.seqOrder)
	b.mu.Unlock()

	if floors > maxRooms || order > maxRooms {
		t.Fatalf("floor table grew past MaxRooms: %d floors, %d order entries, "+
			"cap %d — the fix would reintroduce the unbounded growth the room "+
			"cap prevents", floors, order, maxRooms)
	}
}

func TestControlRoomThatNeverServedALineLeavesNoFloor(t *testing.T) {
	// A room created and immediately reclaimed has no sequence worth keeping.
	// Storing a floor for it would fill the bounded table with entries that
	// preserve nothing.
	b := newTestBox(t, BoxConfig{MaxRooms: 2})

	b.Heartbeat("#quiet", "peer-1")
	// Presence is live here, so force the room to be empty via a zero TTL.
	b.cfg.PresenceTTL = time.Millisecond
	time.Sleep(5 * time.Millisecond)
	b.Reap(time.Now())

	if b.existingRoom("#quiet") != nil {
		t.Fatal("empty room was not released")
	}
	b.mu.Lock()
	_, has := b.seqFloor["#quiet"]
	b.mu.Unlock()
	if has {
		t.Fatal("a room that never served a line left a sequence floor")
	}
}
