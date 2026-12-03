package channel

import (
	"encoding/json"
	"os"
	"sort"
	"time"
)

// boxState is the on-disk snapshot of a box's rooms (lines + nextSeq).
type boxState struct {
	Rooms map[string]roomState `json:"rooms"`
}

type roomState struct {
	Lines   []Line `json:"lines"`
	NextSeq uint64 `json:"next_seq"`
}

// LoadReport states what loading the persisted snapshot DROPPED to bring it
// back inside this box's configured caps.
//
// Why this exists: audit M3 put caps on every WRITE path — rooms, lines per
// room, payload bytes, sender bytes, channel-name bytes — and the LOAD path
// applied none of them. MEASURED 2026-11-28 against the tree before this
// change, real NewPersistentBox with MaxRooms=4 / MaxLines=5:
//
//	snapshot held 50 rooms and 2,000 lines
//	loaded rooms=50, Poll served all 2,000 lines
//	50 rooms > MaxRooms 4, 40 lines/room > MaxLines 5
//	Post then refused a new room with "room limit (4) exceeded" while the box
//	  was already serving fifty
//
// and on a box configured MaxDataLen=16 / MaxSenderLen=4 / MaxNameLen=8, a
// 60,000-byte line was loaded and served.
//
// A cap that only bounds NEW writes is not a bound on the memory the box
// holds. A restart is the one moment the box adopts state nobody capped, and
// on a relay that is exactly the hostile input path M3 was written about: the
// snapshot is a file on disk that a previous process — or anyone who can write
// to that directory — produced.
//
// A count nobody displays is the same defect as a guard nobody calls, so these
// numbers are returned through Box.LoadReport and logged at startup.
type LoadReport struct {
	RoomsDropped  int `json:"rooms_dropped"`   // rooms beyond MaxRooms
	NamesTooLong  int `json:"names_too_long"`  // rooms refused for channel-name length
	LinesDropped  int `json:"lines_dropped"`   // lines beyond MaxLines in a kept room
	DataTooLong   int `json:"data_too_long"`   // lines refused for payload bytes
	SenderTooLong int `json:"sender_too_long"` // lines refused for sender bytes
	LinesExpired  int `json:"lines_expired"`   // lines already past LineTTL at load
	RoomsKept     int `json:"rooms_kept"`      // rooms that survived
	// RoomsUnstated is the ABSENT-vs-ZERO split on the snapshot itself: the
	// file loaded but did not NAME any rooms (the `rooms` key is missing, or
	// explicitly null), which is not the same fact as a snapshot that says the
	// box had none. MEASURED 2026-12-12 through NewPersistentBox over seven
	// snapshot shapes: `{}`, `null` and `{"rooms":null}` all returned
	// Empty()==true with RoomsKept==0, byte-identical on the operator surface to
	// the well-formed empty snapshot `{"rooms":{}}` that this build's own
	// saveBox writes. So a file that never said what rooms exist -- a future
	// schema, a hand edit, or the hostile-input case this file's own header
	// names -- read as a clean start and the daemons logged nothing at all.
	RoomsUnstated bool `json:"rooms_unstated"`
}

// Empty reports whether loading dropped nothing AND the snapshot said what it
// held, so a caller can stay quiet on a clean start instead of printing a row
// of zeroes every time. An unstated snapshot is NOT empty: reporting it as one
// is the absent-as-zero shape, where "this box has no rooms" and "this file
// does not say what rooms exist" print the same nothing.
func (r LoadReport) Empty() bool {
	return !r.RoomsUnstated &&
		r.RoomsDropped == 0 && r.NamesTooLong == 0 && r.LinesDropped == 0 &&
		r.DataTooLong == 0 && r.SenderTooLong == 0 && r.LinesExpired == 0
}

// Dropped reports the total number of rooms not loaded, for one summary line.
func (r LoadReport) Dropped() int { return r.RoomsDropped + r.NamesTooLong }

// saveBox persists all rooms (minus live presence) to b.dir. Caller holds b.mu.
func saveBox(b *Box) error {
	if b.dir == "" {
		return nil
	}
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		return err
	}
	st := boxState{Rooms: map[string]roomState{}}
	for name, r := range b.channels {
		st.Rooms[name] = roomState{Lines: r.lines, NextSeq: r.nextSeq}
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := b.savePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.savePath())
}

// loadBox reads persisted state into b and brings it inside this box's caps.
// Rooms without any live lines are kept so a channel's nextSeq is preserved.
// Caller holds b.mu (via load).
//
// The caps applied here are the SAME cfg fields the write paths use, read
// through the same predicates (withinName), so a tightened configuration a)
// takes effect on the state already on disk and b) cannot drift from what Post
// enforces. A negative cap keeps its documented "unlimited" meaning in both
// places.
func loadBox(b *Box) error {
	if b.dir == "" {
		return nil
	}
	raw, err := os.ReadFile(b.savePath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil // first run
		}
		return err
	}
	var st boxState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}

	// Deterministic room selection. Go randomises map iteration, so an
	// over-cap snapshot would keep a different subset on every restart and a
	// test could pass or fail by luck. Sorting by name makes "which rooms
	// survived" a stated rule rather than a coin toss.
	names := make([]string, 0, len(st.Rooms))
	for name := range st.Rooms {
		names = append(names, name)
	}
	sort.Strings(names)

	now := time.Now()
	// A snapshot that does not NAME its rooms is a distinct fact from one that
	// says it has none. json.Unmarshal leaves the map nil for a missing key AND
	// for an explicit null, and allocates it for `{}`, so nil is exactly the
	// "the file did not say" case. Recorded before the loop because the loop
	// would otherwise report a tidy zero for a file that stated nothing.
	var report = LoadReport{RoomsUnstated: st.Rooms == nil}
	cutoff := int64(0)
	if b.cfg.LineTTL > 0 {
		cutoff = now.Add(-b.cfg.LineTTL).UnixMilli()
	}
	for _, name := range names {
		rs := st.Rooms[name]
		if !b.withinName(name) {
			report.NamesTooLong++
			continue
		}
		if b.cfg.MaxRooms > 0 && len(b.channels) >= b.cfg.MaxRooms {
			report.RoomsDropped++
			continue
		}
		r := &room{nextSeq: rs.NextSeq, presence: map[string]int64{}}
		if r.nextSeq == 0 {
			r.nextSeq = 1
		}
		keep := make([]Line, 0, len(rs.Lines))
		for _, ln := range rs.Lines {
			// Payload and sender caps are per line, so an oversized line is
			// dropped individually: refusing the whole room would discard the
			// good lines beside it, and keeping it would serve bytes the box
			// is configured never to hold.
			if b.cfg.MaxDataLen > 0 && len(ln.Data) > b.cfg.MaxDataLen {
				report.DataTooLong++
				continue
			}
			if b.cfg.MaxSenderLen > 0 && len(ln.Sender) > b.cfg.MaxSenderLen {
				report.SenderTooLong++
				continue
			}
			// Already expired. Poll would drop these on first read, but they
			// occupy memory until someone polls, which is the whole cost.
			if cutoff != 0 && ln.TS < cutoff {
				report.LinesExpired++
				continue
			}
			keep = append(keep, ln)
		}
		// Ring cap keeps the NEWEST lines, matching Post's drop-oldest rule, so
		// a restart trims the same end a live box would have.
		if b.cfg.MaxLines > 0 && len(keep) > b.cfg.MaxLines {
			dropped := len(keep) - b.cfg.MaxLines
			keep = append([]Line(nil), keep[dropped:]...)
			report.LinesDropped += dropped
		}
		r.lines = keep
		b.channels[name] = r
		report.RoomsKept++
	}
	b.loadReport = report
	return nil
}
