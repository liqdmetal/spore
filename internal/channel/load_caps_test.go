package channel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// The channel box's DoS caps (audit M3) bound every WRITE path and the LOAD
// path applied none of them. MEASURED 2026-11-28 against the tree before this
// change, real NewPersistentBox:
//
//	snapshot 50 rooms / 2,000 lines, caps MaxRooms=4 / MaxLines=5
//	  -> loaded rooms=50, and Poll SERVED all 2,000 lines
//	  -> Post then refused a new room "room limit (4) exceeded" while the box
//	     was already serving fifty
//	snapshot one 60,000-byte line, caps MaxDataLen=16 / MaxSenderLen=4
//	  -> loaded and served, 60,000 bytes under a 16-byte cap
//
// The snapshot is a file a previous process produced, so this is the hostile
// input path M3 was written about: a cap that only bounds NEW writes does not
// bound the memory the box holds.
//
// THE GUARDS TOUCH ONLY SYMBOLS THAT EXIST ON BOTH TREES — NewPersistentBox,
// Poll, and the package-internal channels/lines — so each one is a real
// two-tree measurement rather than a compile error. `LoadReport` is introduced
// by the fix, so any assertion on it fails the pre-change tree at compile time
// and bounds nothing; the test that reads it says so in its docstring and is
// deliberately not counted as a guard.

const testNS = 1_000_000 // 1 ms in ns, to keep TS arithmetic readable

func snapshot(t *testing.T, rooms map[string]roomState) string {
	t.Helper()
	dir := t.TempDir()
	raw, err := json.Marshal(boxState{Rooms: rooms})
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "channels.json"), raw, 0o600); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}
	return dir
}

func linesOf(n int, dataLen int, ts int64) []Line {
	out := make([]Line, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, Line{Seq: uint64(i + 1), TS: ts, Sender: "s",
			Data: make([]byte, dataLen)})
	}
	return out
}

// open a box over dir and return it plus its rooms in a stable order.
func openBox(t *testing.T, cfg BoxConfig, dir string) (*Box, []string) {
	t.Helper()
	b, err := NewPersistentBox(cfg, dir)
	if err != nil {
		t.Fatalf("NewPersistentBox: %v", err)
	}
	t.Cleanup(b.Stop)
	names := make([]string, 0, len(b.channels))
	for name := range b.channels {
		names = append(names, name)
	}
	sort.Strings(names)
	return b, names
}

// ------------------------------------------------------------------ guards ---
// Each FAILS on the tree before the fix and passes after.

func TestLoadRefusesRoomsBeyondMaxRooms(t *testing.T) {
	rooms := map[string]roomState{}
	now := time.Now().UnixMilli()
	for i := 0; i < 50; i++ {
		name := "chan-" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26))
		rooms[name] = roomState{Lines: linesOf(1, 8, now), NextSeq: 2}
	}
	b, names := openBox(t, BoxConfig{MaxRooms: 4}, snapshot(t, rooms))
	if len(names) > b.cfg.MaxRooms {
		t.Fatalf("loaded %d rooms against MaxRooms=%d: a cap that bounds only "+
			"New writes does not bound the memory the box holds",
			len(names), b.cfg.MaxRooms)
	}
}

func TestLoadTrimsLinesToMaxLines(t *testing.T) {
	now := time.Now().UnixMilli()
	dir := snapshot(t, map[string]roomState{
		"c": {Lines: linesOf(40, 8, now), NextSeq: 41},
	})
	b, _ := openBox(t, BoxConfig{MaxLines: 5, MaxPollBytes: -1}, dir)
	if got := len(b.Poll("c", 0)); got > b.cfg.MaxLines {
		t.Fatalf("Poll served %d lines against MaxLines=%d, so the ring cap did "+
			"not apply to loaded state", got, b.cfg.MaxLines)
	}
}

func TestLoadTrimsToTheNewestLines(t *testing.T) {
	// The ring cap keeps the newest on every write path, so a restart must trim
	// the same end. Keeping the oldest would serve a reader stale lines and
	// drop the state of the work.
	now := time.Now().UnixMilli()
	dir := snapshot(t, map[string]roomState{
		"c": {Lines: linesOf(10, 8, now), NextSeq: 11},
	})
	b, _ := openBox(t, BoxConfig{MaxLines: 3, MaxPollBytes: -1}, dir)
	got := b.Poll("c", 0)
	if len(got) != 3 {
		t.Fatalf("Poll served %d lines, want 3", len(got))
	}
	if got[0].Seq != 8 || got[2].Seq != 10 {
		t.Fatalf("kept seqs %d..%d, want the newest 8..10", got[0].Seq, got[2].Seq)
	}
}

func TestLoadDropsLinesAboveMaxDataLen(t *testing.T) {
	now := time.Now().UnixMilli()
	dir := snapshot(t, map[string]roomState{
		"c": {Lines: []Line{
			{Seq: 1, TS: now, Sender: "s", Data: make([]byte, 60000)},
			{Seq: 2, TS: now, Sender: "s", Data: make([]byte, 4)},
		}, NextSeq: 3},
	})
	b, _ := openBox(t, BoxConfig{MaxDataLen: 16, MaxPollBytes: -1}, dir)
	for _, ln := range b.Poll("c", 0) {
		if len(ln.Data) > b.cfg.MaxDataLen {
			t.Fatalf("served a %d-byte line against MaxDataLen=%d",
				len(ln.Data), b.cfg.MaxDataLen)
		}
	}
}

func TestLoadDropsLinesAboveMaxSenderLen(t *testing.T) {
	now := time.Now().UnixMilli()
	dir := snapshot(t, map[string]roomState{
		"c": {Lines: []Line{
			{Seq: 1, TS: now, Sender: "a-sender-name-far-too-long", Data: []byte("x")},
			{Seq: 2, TS: now, Sender: "ok", Data: []byte("x")},
		}, NextSeq: 3},
	})
	b, _ := openBox(t, BoxConfig{MaxSenderLen: 4, MaxPollBytes: -1}, dir)
	for _, ln := range b.Poll("c", 0) {
		if len(ln.Sender) > b.cfg.MaxSenderLen {
			t.Fatalf("served a line whose sender is %d bytes against "+
				"MaxSenderLen=%d", len(ln.Sender), b.cfg.MaxSenderLen)
		}
	}
}

func TestLoadDropsRoomsWithAnOversizedName(t *testing.T) {
	now := time.Now().UnixMilli()
	long := "channel-name-that-is-way-too-long"
	dir := snapshot(t, map[string]roomState{
		long: {Lines: linesOf(1, 4, now), NextSeq: 2},
		"ok": {Lines: linesOf(1, 4, now), NextSeq: 2},
	})
	b, names := openBox(t, BoxConfig{MaxNameLen: 4, MaxPollBytes: -1}, dir)
	if b.existingRoom(long) != nil {
		t.Fatalf("loaded a room whose name is %d bytes against MaxNameLen=%d",
			len(long), b.cfg.MaxNameLen)
	}
	if len(names) != 1 || names[0] != "ok" {
		t.Fatalf("kept rooms %v, want just [ok]", names)
	}
}

func TestLoadDropsExpiredLines(t *testing.T) {
	// Poll would drop these on first read, but they occupy memory until someone
	// polls, which is the entire cost on a relay that may never be polled.
	old := time.Now().Add(-2 * time.Hour).UnixMilli()
	fresh := time.Now().UnixMilli()
	dir := snapshot(t, map[string]roomState{
		"c": {Lines: linesOf(30, 8, old), NextSeq: 31},
	})
	b, _ := openBox(t, BoxConfig{LineTTL: time.Hour, MaxPollBytes: -1}, dir)
	r := b.existingRoom("c")
	if r == nil {
		t.Fatalf("room vanished; the expiry rule must drop lines, not the room")
	}
	if len(r.lines) != 0 {
		t.Fatalf("%d expired lines are held in memory; LineTTL=%s should have "+
			"removed them at load", len(r.lines), b.cfg.LineTTL)
	}
	// A room kept for its cursor must still carry a usable nextSeq, and a fresh
	// line must still post into it.
	if _, err := b.Post("c", "s", false, []byte("x")); err != nil {
		t.Fatalf("post into an emptied room: %v", err)
	}
	if got := b.Poll("c", 0); len(got) != 1 || got[0].TS < fresh {
		t.Fatalf("expected the one fresh line, got %d", len(got))
	}
}

// TestControlLoadIsDeterministicUnderTheRoomCap is a CONTROL, and it was filed
// as a guard until the negative control ran: on the pre-change tree loadBox
// capped nothing, so both loads kept all 40 rooms and this passed there too. A
// test that passes on the tree before the fix bounds nothing about that fix,
// whatever it is named.
//
// It still earns its place on the FIXED tree: Go randomises map iteration, so
// an over-cap snapshot that kept "the first N" would keep a different subset on
// every restart. Recorded here rather than quietly relabelled.
func TestControlLoadIsDeterministicUnderTheRoomCap(t *testing.T) {
	// Go randomises map iteration, so an over-cap snapshot that kept "the first
	// N" would keep a different subset on every restart and a test could pass
	// by luck. The surviving set must be a stated rule (sorted by name).
	now := time.Now().UnixMilli()
	rooms := map[string]roomState{}
	for i := 0; i < 40; i++ {
		name := "r" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26))
		rooms[name] = roomState{Lines: linesOf(1, 4, now), NextSeq: 2}
	}
	dir := snapshot(t, rooms)
	first, firstNames := openBox(t, BoxConfig{MaxRooms: 5}, dir)
	_ = first
	second, secondNames := openBox(t, BoxConfig{MaxRooms: 5}, dir)
	_ = second
	if len(firstNames) != len(secondNames) {
		t.Fatalf("two loads kept %d then %d rooms", len(firstNames), len(secondNames))
	}
	for i := range firstNames {
		if firstNames[i] != secondNames[i] {
			t.Fatalf("two loads of one snapshot kept different rooms: %v vs %v",
				firstNames, secondNames)
		}
	}
}

// ---------------------------------------------------------------- controls ---
// Each PASSES on the tree before the fix, so a green guard cannot be a broken
// harness.

func TestControlASnapshotInsideTheCapsLoadsCompletely(t *testing.T) {
	now := time.Now().UnixMilli()
	dir := snapshot(t, map[string]roomState{
		"a": {Lines: linesOf(3, 8, now), NextSeq: 9},
		"b": {Lines: linesOf(2, 8, now), NextSeq: 3},
	})
	b, names := openBox(t, BoxConfig{MaxRooms: 10, MaxLines: 10, MaxDataLen: 64,
		MaxPollBytes: -1}, dir)
	if len(names) != 2 {
		t.Fatalf("kept %d rooms, want 2: %v", len(names), names)
	}
	if got := len(b.Poll("a", 0)); got != 3 {
		t.Fatalf("room a holds %d lines, want 3", got)
	}
	if got := len(b.Poll("b", 0)); got != 2 {
		t.Fatalf("room b holds %d lines, want 2", got)
	}
	// nextSeq must survive the load, or a client cursor from before the restart
	// would see no new lines.
	if r := b.existingRoom("a"); r.nextSeq != 9 {
		t.Fatalf("nextSeq=%d, want 9 preserved", r.nextSeq)
	}
}

func TestControlUnlimitedCapsStayUnlimited(t *testing.T) {
	now := time.Now().UnixMilli()
	dir := snapshot(t, map[string]roomState{
		"c": {Lines: linesOf(50, 8, now), NextSeq: 51},
	})
	// A negative cap is documented as unlimited on every write path; the load
	// path must read it the same way.
	b, _ := openBox(t, BoxConfig{MaxRooms: -1, MaxLines: -1, MaxDataLen: -1,
		MaxPollBytes: -1}, dir)
	if got := len(b.Poll("c", 0)); got != 50 {
		t.Fatalf("unlimited caps served %d of 50 lines", got)
	}
}

func TestControlAFreshDirectoryLoadsNothing(t *testing.T) {
	b, names := openBox(t, BoxConfig{MaxRooms: 4}, t.TempDir())
	if len(names) != 0 {
		t.Fatalf("a fresh directory produced %d rooms", len(names))
	}
	if _, err := b.Post("new", "s", false, []byte("x")); err != nil {
		t.Fatalf("post into a fresh box: %v", err)
	}
}
