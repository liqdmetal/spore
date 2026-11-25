package channel

// The load report is a symbol the FIX introduces, so these two tests live in
// their own file. Keeping them beside the consequence guards in
// load_caps_test.go made the whole package fail to COMPILE against the
// pre-change tree ("b.LoadReport undefined"), and a compile error measures
// nothing: the first negative-control run reported every guard as failing for
// a reason that had nothing to do with the caps. The guards that carry the
// two-tree proof are in load_caps_test.go and touch only symbols that exist on
// both trees.
//
// These two exist because a count nobody displays is the same defect as a
// guard nobody calls: the fix drops state at load, so it has to say how much.

import (
	"testing"
	"time"
)

func TestLoadReportStatesWhatItDropped(t *testing.T) {
	now := time.Now().UnixMilli()
	rooms := map[string]roomState{}
	for i := 0; i < 12; i++ {
		name := "c" + string(rune('a'+i))
		rooms[name] = roomState{Lines: linesOf(9, 4, now), NextSeq: 10}
	}
	b, _ := openBox(t, BoxConfig{MaxRooms: 3, MaxLines: 5, MaxPollBytes: -1},
		snapshot(t, rooms))
	report := b.LoadReport()
	if report.RoomsDropped != 9 {
		t.Fatalf("RoomsDropped=%d, want 9 (12 rooms, cap 3)",
			report.RoomsDropped)
	}
	if report.LinesDropped != 3*4 {
		t.Fatalf("LinesDropped=%d, want 12 (3 kept rooms x 4 lines over cap 5)",
			report.LinesDropped)
	}
	if report.RoomsKept != 3 {
		t.Fatalf("RoomsKept=%d, want 3", report.RoomsKept)
	}
	if report.Empty() {
		t.Fatalf("a load that dropped %d rooms reports itself empty",
			report.RoomsDropped)
	}
}

func TestLoadReportIsEmptyOnACleanLoad(t *testing.T) {
	now := time.Now().UnixMilli()
	dir := snapshot(t, map[string]roomState{
		"a": {Lines: linesOf(2, 8, now), NextSeq: 3},
	})
	b, _ := openBox(t, BoxConfig{MaxRooms: 8, MaxLines: 8, MaxDataLen: 64,
		MaxPollBytes: -1}, dir)
	if report := b.LoadReport(); !report.Empty() {
		t.Fatalf("a clean load reported losses it did not cause: %+v", report)
	}
}
