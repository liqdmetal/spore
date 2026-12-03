package channel

// A snapshot that does not NAME its rooms loaded as a clean, empty box.
//
// WHY THIS FILE EXISTS
// --------------------
// `loadBox` reads the persisted snapshot with `json.Unmarshal` into `boxState`.
// Go leaves the `Rooms` map nil for a MISSING `rooms` key and for an explicit
// `null`, and allocates it for `{}`. The load loop then walked
// `for name := range st.Rooms`, which iterates zero times over a nil map, so
// every one of those shapes produced the same zero-valued `LoadReport`:
//
//	RoomsKept 0, RoomsDropped 0, LinesDropped 0, Empty() == true
//
// which is byte-identical on the operator surface to the well-formed empty
// snapshot `{"rooms":{}}` that this build's own `saveBox` writes. Both channel
// daemons gate their startup line on `!lr.Empty()`, so a file that never said
// what rooms exist logged NOTHING AT ALL -- the absent-as-zero shape, where
// "this box holds no rooms" and "this file does not state what rooms exist"
// print the same nothing.
//
// Reachable, not hypothetical. persist.go's own header names the threat: "the
// snapshot is a file on disk that a previous process -- or anyone who can write
// to that directory -- produced." A future schema, a hand edit, or a
// truncated/rewritten file is exactly this input.
//
// MEASURED 2026-12-12 through the real `NewPersistentBox` at HEAD, seven shapes:
//
//	no_file       ok  Empty()=true  RoomsKept=0 dropped=0
//	empty_obj  {} ok  Empty()=true  RoomsKept=0 dropped=0   <-- does not state rooms
//	null          ok  Empty()=true  RoomsKept=0 dropped=0   <-- does not state rooms
//	rooms_null    ok  Empty()=true  RoomsKept=0 dropped=0   <-- does not state rooms
//	rooms_empty   ok  Empty()=true  RoomsKept=0 dropped=0   <-- states: zero rooms
//	truncated     ERROR: unexpected end of JSON input
//	wrong_type    ERROR: json: cannot unmarshal array into ... boxState.rooms
//
// THE INVARIANT: an unstated snapshot is not an empty one, and the two must be
// distinguishable both before and after the daemons' `if !lr.Empty()` gate.
// A clean start (`{"rooms":{}}`) and a first run (no file) must BOTH stay quiet,
// because neither is a loss and printing a warning on every fresh box would
// train the operator to ignore the line that matters.
//
// Every arm below is BEHAVIOURAL on purpose: it reads only `Empty()`, the
// exported counts, and the report's JSON. No arm names the new field directly,
// so this whole file COMPILES against the pre-change tree and the negative
// control below measures behaviour rather than a build error -- a control that
// dies of a compile failure measures nothing (the lesson recorded at the top of
// load_report_test.go, where exactly this bit a previous fix).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rawSnapshot writes an arbitrary on-disk body verbatim, so the malformed and
// rooms-less shapes can be driven. The shared `snapshot` helper marshals a real
// boxState and therefore cannot produce them.
func rawSnapshot(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "channels.json"), []byte(body), 0o600); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}
	return dir
}

// probeLoad opens a fresh persistent box over dir and returns its report. A
// permissive cap set keeps the cap paths out of the way: this file is about what
// the snapshot SAID, not about what the caps dropped.
func probeLoad(t *testing.T, dir string) (LoadReport, error) {
	t.Helper()
	b, err := NewPersistentBox(BoxConfig{
		LineTTL:     24 * time.Hour,
		PresenceTTL: time.Minute,
		ReapEvery:   time.Hour,
		MaxRooms:    8,
		MaxLines:    64,
	}, dir)
	if err != nil {
		return LoadReport{}, err
	}
	t.Cleanup(b.Stop)
	return b.LoadReport(), nil
}

// unstatedBodies are the on-disk shapes that do not name any room.
var unstatedBodies = map[string]string{
	"missing_rooms_key": `{}`,
	"json_null":         `null`,
	"explicit_null_map": `{"rooms":null}`,
}

func TestAnUnstatedSnapshotIsNotAnEmptyOne(t *testing.T) {
	for name, body := range unstatedBodies {
		t.Run(name, func(t *testing.T) {
			report, err := probeLoad(t, rawSnapshot(t, body))
			if err != nil {
				t.Fatalf("%s: load refused the snapshot outright: %v", name, err)
			}
			if report.Empty() {
				t.Fatalf("%s: Empty() answered true for a snapshot that never "+
					"stated what rooms it held, so the daemons log nothing and a "+
					"silent zero reads as a clean start: %+v", name, report)
			}
			if !report.RoomsUnstated {
				t.Fatalf("%s: RoomsUnstated is false, so the report claims the "+
					"file stated an empty room set: %+v", name, report)
			}
		})
	}
}

func TestAWellFormedEmptySnapshotStaysQuiet(t *testing.T) {
	// CONTROL IN THE OTHER DIRECTION, and it is the reason the fix is not just
	// "always warn". `{"rooms":{}}` is what saveBox writes for a box with no
	// rooms; it STATES that fact. Warning on it would fire on every fresh box.
	report, err := probeLoad(t, rawSnapshot(t, `{"rooms":{}}`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !report.Empty() {
		t.Fatalf("a snapshot that states it holds no rooms reported a loss, so "+
			"every fresh box would print a warning row: %+v", report)
	}
	if report.RoomsUnstated {
		t.Fatalf(`{"rooms":{}} set RoomsUnstated, which conflates "states zero `+
			`rooms" with "states nothing": %+v`, report)
	}
}

func TestAFirstRunStaysQuiet(t *testing.T) {
	// No file at all is a first run, not an unstated snapshot: there is nothing
	// on disk that failed to say what it held.
	report, err := probeLoad(t, t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !report.Empty() {
		t.Fatalf("a first run (no snapshot file) reported a loss: %+v", report)
	}
	if report.RoomsUnstated {
		t.Fatalf("a first run set RoomsUnstated, but no snapshot existed to be "+
			"unstated: %+v", report)
	}
}

func TestTheTwoEmptyStatesAreDistinguishable(t *testing.T) {
	// GUARD. This is the whole point: `{}` and `{"rooms":{}}` must not answer the
	// same. Pinned as a DIFFERENCE rather than as two separate expectations, so a
	// future change that makes both noisy (or both silent) reddens here even if
	// each individual arm above were relaxed.
	unstated, err := probeLoad(t, rawSnapshot(t, `{}`))
	if err != nil {
		t.Fatalf("load unstated: %v", err)
	}
	statedEmpty, err := probeLoad(t, rawSnapshot(t, `{"rooms":{}}`))
	if err != nil {
		t.Fatalf("load stated-empty: %v", err)
	}
	if unstated.Empty() == statedEmpty.Empty() {
		t.Fatalf("a snapshot that states nothing and one that states zero rooms "+
			"both answered Empty()=%v, so the operator cannot tell an unreadable "+
			"file from an empty box: unstated=%+v stated_empty=%+v",
			unstated.Empty(), unstated, statedEmpty)
	}
}

func TestTheReportCarriesTheDistinctionToTheOperator(t *testing.T) {
	// GUARD. The two daemons gate on `!lr.Empty()` and log the counts; the JSON
	// tag is what a non-Go consumer reads. A field no consumer reads is the
	// defect this file keeps finding, so the distinction has to survive
	// serialisation, not just live in memory.
	report, err := probeLoad(t, rawSnapshot(t, `{}`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if !strings.Contains(string(raw), `"rooms_unstated":true`) {
		t.Fatalf("the report does not serialise the unstated flag, so a log "+
			"line or a JSON consumer cannot distinguish it: %s", raw)
	}

	stated, err := probeLoad(t, rawSnapshot(t, `{"rooms":{}}`))
	if err != nil {
		t.Fatalf("load stated-empty: %v", err)
	}
	rawStated, err := json.Marshal(stated)
	if err != nil {
		t.Fatalf("marshal stated report: %v", err)
	}
	if !strings.Contains(string(rawStated), `"rooms_unstated":false`) {
		t.Fatalf("the stated-empty report does not serialise the flag as false: %s",
			rawStated)
	}
}

func TestAnUnstatedSnapshotDoesNotMaskTheCapCounts(t *testing.T) {
	// GUARD. The new flag must sit BESIDE the existing loss numbers, not replace
	// them. A five-byte `{}` is easy; the hard case is a snapshot that STATES its
	// rooms AND exceeds the caps, which must keep reporting what it dropped.
	//
	// This opens its own box rather than reusing probeLoad, because probeLoad's
	// permissive cap (MaxRooms 8) is deliberately out of the way and would make
	// this arm assert a drop that cannot happen -- the first version did exactly
	// that and went red on its own fixture.
	now := time.Now().UnixMilli()
	rooms := map[string]roomState{}
	for i := 0; i < 6; i++ {
		rooms["c"+string(rune('a'+i))] = roomState{Lines: linesOf(2, 8, now), NextSeq: 3}
	}
	b, err := NewPersistentBox(BoxConfig{
		LineTTL:     24 * time.Hour,
		PresenceTTL: time.Minute,
		ReapEvery:   time.Hour,
		MaxRooms:    4, // six rooms on disk, cap four -> two dropped
		MaxLines:    64,
	}, snapshot(t, rooms))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(b.Stop)
	report := b.LoadReport()
	if report.RoomsDropped != 2 {
		t.Fatalf("RoomsDropped=%d, want 2 (6 rooms on disk, cap 4): %+v",
			report.RoomsDropped, report)
	}
	if report.RoomsUnstated {
		t.Fatalf("a snapshot that names six rooms set RoomsUnstated: %+v", report)
	}
	if report.Empty() {
		t.Fatalf("a load that dropped rooms reported itself empty: %+v", report)
	}
}
