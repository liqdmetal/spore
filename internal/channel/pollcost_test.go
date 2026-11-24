package channel

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// One poll must cost a bounded amount no matter how much the box keeps.
//
// THE GAP THIS CLOSES
// -------------------
// MaxLines bounds what the box KEEPS. It never bounded what one request COSTS,
// and Poll copied every line in the room into a fresh slice under the mutex
// before the server serialized all of it. So at the shipped defaults
// (MaxLines=2000, MaxDataLen=4096) a single `GET /lines?after=0` against a full
// room emitted 11,104,895 B -- 135.56% of the 8,192,000 B the room held, the
// excess being JSON envelope and base64 expansion. Every client re-read the
// whole room on every poll, so one full room was a permanent egress bill and a
// permanent lock-contention point rather than a one-off write cost.
//
// MEASURED 2026-11-27 on the shipped defaults, one instrument both sides:
//
//	before  one poll 11,104,895 B (10.59 MiB)  10 concurrent polls 105.90 MiB
//	after   one poll    344,155 B ( 0.33 MiB)  10 concurrent polls   3.28 MiB
//	                    32.27x smaller        4.20% of the room
//
// THE FIX IS A PAGE, NOT A TRUNCATION
// -----------------------------------
// The page is capped in BYTES rather than in lines so the ceiling holds whatever
// MaxDataLen is tuned to, and the cursor semantics are UNCHANGED (`seq > after`),
// so a caller drains with the loop it already had: poll until no lines come back.
// Three properties are guarded because each is a way paging could be worse than
// the defect it fixes:
//
//	1. no line may be LOST between pages      (drain yields every seq, in order)
//	2. no line may STALL the cursor forever   (an oversized line is returned)
//	3. a small room must be unaffected        (control: everything, one poll)
//
// WHY THE NEGATIVE CONTROL IS A MUTATION BATTERY
// ----------------------------------------------
// This feature cannot be expressed on the pre-fix tree AT ALL: MaxPollBytes does
// not exist there, so any test that names it fails to COMPILE rather than
// failing as a guard. Per this lane's rule, the load-bearing proof is therefore
// a battery that disables each half of the fix in a COPY of the source and
// requires the guards to go red. The copy is applied with `go test -overlay`, so
// nothing is written into the repository while the suite runs.
//
// The two guards that use only shipped surface (a full room, the real handler)
// are additionally shown failing on the pre-fix source via
// C:/testingtemp/spore-pollcost-20261127/ov-before.json; that run is recorded in
// the lane receipt, not repeated here, because it needs a file outside the repo.

func pollBox(t *testing.T, cfg BoxConfig, page int) *Box {
	t.Helper()
	if cfg.LineTTL == 0 {
		cfg.LineTTL = time.Hour
	}
	if cfg.PresenceTTL == 0 {
		cfg.PresenceTTL = time.Minute
	}
	if cfg.ReapEvery == 0 {
		cfg.ReapEvery = time.Hour
	}
	cfg.MaxPollBytes = page
	return NewBox(cfg)
}

func fullRoom(t *testing.T, b *Box, ch string, lines int) {
	t.Helper()
	payload := []byte(strings.Repeat("A", b.cfg.MaxDataLen))
	for i := 0; i < lines; i++ {
		if _, err := b.Post(ch, "s", false, payload); err != nil {
			t.Fatalf("post %d: %v", i, err)
		}
	}
}

// drain pages from seq 0 to the end, returning every seq seen, in order. This is
// the client loop the protocol already had -- unchanged by this fix.
func drain(t *testing.T, b *Box, ch string) ([]uint64, int) {
	t.Helper()
	var seen []uint64
	var cursor uint64
	pages := 0
	for {
		got := b.Poll(ch, cursor)
		pages++
		if len(got) == 0 {
			return seen, pages - 1
		}
		for _, ln := range got {
			if ln.Seq <= cursor {
				t.Fatalf("poll returned seq %d at or below cursor %d: the cursor "+
					"must strictly advance or the caller loops forever",
					ln.Seq, cursor)
			}
			seen = append(seen, ln.Seq)
			cursor = ln.Seq
		}
		if pages > 10000 {
			t.Fatalf("paging did not terminate after %d pages", pages)
		}
	}
}

// GUARD: the bytes ONE poll puts on the wire are bounded by the page, not by the
// room. Measured through the real handler, because that is where the cost is
// actually paid.
func TestPollResponseIsBoundedByThePageNotTheRoom(t *testing.T) {
	b := pollBox(t, BoxConfig{}, 0) // 0 = derive the shipped default
	fullRoom(t, b, "#big", b.cfg.MaxLines)

	kept, _ := drain(t, b, "#big")
	if len(kept) != b.cfg.MaxLines {
		t.Fatalf("the box kept %d of %d posted lines", len(kept), b.cfg.MaxLines)
	}
	roomBytes := len(kept) * b.cfg.MaxDataLen

	srv := NewServer(b)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/lines?channel=%23big&after=0", nil))
	if rec.Code != 200 {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	emitted := rec.Body.Len()

	if emitted >= roomBytes {
		t.Fatalf("one poll emitted %d B for a %d B room: the response is not "+
			"paged, so every client pays for the whole room on every poll",
			emitted, roomBytes)
	}
	var page []Line
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("response is not a JSON line array: %v", err)
	}
	if len(page) == 0 {
		t.Fatal("the page was empty on a full room: a cap that emits nothing " +
			"is an outage, not a bound")
	}
	t.Logf("emitted %d B (%.2f%% of the %d B room) in %d lines",
		emitted, 100*float64(emitted)/float64(roomBytes), roomBytes, len(page))
}

// GUARD: paging must not lose a line. Every posted seq appears exactly once as
// the caller drains with unchanged cursor semantics.
func TestPollPagingLosesNoLine(t *testing.T) {
	b := pollBox(t, BoxConfig{}, 0)
	const n = 500
	fullRoom(t, b, "#drain", n)

	seen, pages := drain(t, b, "#drain")
	if len(seen) != n {
		t.Fatalf("drained %d lines, posted %d: %d line(s) were lost between pages",
			len(seen), n, n-len(seen))
	}
	for i, seq := range seen {
		if seq != uint64(i+1) {
			t.Fatalf("seq %d at position %d: paging reordered or skipped", seq, i)
		}
	}
	if pages < 2 {
		t.Fatalf("drained %d lines in %d page(s): the room never needed paging, "+
			"so this proves nothing about it", n, pages)
	}
	t.Logf("drained %d distinct lines over %d pages", len(seen), pages)
}

// GUARD: a single line larger than the page must still be returned. Withholding
// it strands the cursor on a line the caller is entitled to read, which is a
// worse failure than an oversized page of one.
func TestPollReturnsALineBiggerThanThePage(t *testing.T) {
	b := pollBox(t, BoxConfig{MaxDataLen: 4096}, 128)
	big := []byte(strings.Repeat("B", 4096))
	posted, err := b.Post("#huge", "s", false, big)
	if err != nil {
		t.Fatalf("post: %v", err)
	}

	got := b.Poll("#huge", 0)
	if len(got) != 1 {
		t.Fatalf("a %d B line against a %d B page returned %d lines, want 1: "+
			"refusing an oversized line stalls the cursor forever",
			len(big), b.cfg.MaxPollBytes, len(got))
	}
	if got[0].Seq != posted.Seq {
		t.Fatalf("returned seq %d, posted %d", got[0].Seq, posted.Seq)
	}
	if next := b.Poll("#huge", got[0].Seq); len(next) != 0 {
		t.Fatalf("cursor did not advance past the oversized line: %d more lines",
			len(next))
	}
}

// CONTROL: a room smaller than one page is returned in a single call, so a
// normal client sees no change at all.
func TestPollSmallRoomIsUnchanged(t *testing.T) {
	b := pollBox(t, BoxConfig{}, 0)
	for i := 0; i < 3; i++ {
		if _, err := b.Post("#small", "s", false, []byte("hello")); err != nil {
			t.Fatalf("post: %v", err)
		}
	}
	if got := b.Poll("#small", 0); len(got) != 3 {
		t.Fatalf("a 3-line room returned %d lines in one poll, want 3", len(got))
	}
}

// CONTROL: the cursor contract is untouched -- strictly seq > after.
func TestPollStillReturnsStrictlyAfterTheCursor(t *testing.T) {
	b := pollBox(t, BoxConfig{}, 0)
	for i := 0; i < 5; i++ {
		if _, err := b.Post("#cur", "s", false, []byte("x")); err != nil {
			t.Fatalf("post: %v", err)
		}
	}
	got := b.Poll("#cur", 3)
	if len(got) != 2 {
		t.Fatalf("after=3 returned %d lines, want 2 (seq 4 and 5)", len(got))
	}
	if got[0].Seq != 4 || got[1].Seq != 5 {
		t.Fatalf("got seqs %d,%d, want 4,5", got[0].Seq, got[1].Seq)
	}
}

// MUTATION BATTERY: disable each half of the fix in a COPY of the source and
// require a guard to fail. Applied through `go test -overlay`, so the repository
// is never written to while the suite runs.
func TestPollPagingMutationsAreCaught(t *testing.T) {
	if testing.Short() {
		t.Skip("mutation battery runs go test; skipped in -short")
	}
	source, err := os.ReadFile("channel.go")
	if err != nil {
		t.Fatalf("read channel.go: %v", err)
	}
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("module root: %v", err)
	}
	sourceAbs, err := filepath.Abs("channel.go")
	if err != nil {
		t.Fatalf("channel.go path: %v", err)
	}

	// The guards that must notice. The battery test itself is excluded or it
	// would re-run inside the mutant.
	const guards = "TestPollResponseIsBoundedByThePageNotTheRoom|" +
		"TestPollReturnsALineBiggerThanThePage"

	mutations := []struct {
		name string
		old  string
		new  string
	}{
		{
			name: "page cap effectively removed",
			// A threshold this large can never bind, which disables the cap
			// while keeping `page` used -- replacing the condition with `if
			// false` would be an unused-variable COMPILE error, and a compile
			// error proves nothing about the guard.
			old: "\t\tif b.cfg.MaxPollBytes > 0 {",
			new: "\t\tif b.cfg.MaxPollBytes > 1<<40 {",
		},
		{
			name: "oversized line withheld (cursor stalls)",
			// Dropping the `len(out) > 0` half means a first line bigger than
			// the page breaks before being appended: the response is empty and
			// the caller can never advance past it.
			old: "\t\t\tif len(out) > 0 && page+cost > b.cfg.MaxPollBytes {",
			new: "\t\t\tif page+cost > b.cfg.MaxPollBytes {",
		},
	}

	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			if !bytes.Contains(source, []byte(m.old)) {
				t.Fatalf("ANCHOR NOT FOUND, mutation not applied: %q", m.old)
			}
			dir := t.TempDir()
			mutant := filepath.Join(dir, "channel.go")
			mutated := bytes.Replace(source, []byte(m.old), []byte(m.new), 1)
			if bytes.Equal(mutated, source) {
				t.Fatal("mutation produced identical source")
			}
			if err := os.WriteFile(mutant, mutated, 0o644); err != nil {
				t.Fatalf("write mutant: %v", err)
			}
			overlayPath := filepath.Join(dir, "overlay.json")
			overlay, err := json.Marshal(map[string]any{
				"Replace": map[string]string{sourceAbs: mutant},
			})
			if err != nil {
				t.Fatalf("marshal overlay: %v", err)
			}
			if err := os.WriteFile(overlayPath, overlay, 0o644); err != nil {
				t.Fatalf("write overlay: %v", err)
			}

			cmd := exec.Command("go", "test", "./internal/channel/",
				"-run", guards, "-count=1", "-overlay", overlayPath)
			cmd.Dir = moduleRoot
			out, runErr := cmd.CombinedOutput()
			if runErr == nil {
				t.Fatalf("mutation %q was NOT caught: the guards passed against "+
					"a source with that half of the fix disabled.\noutput:\n%s",
					m.name, out)
			}
			if bytes.Contains(out, []byte("ANCHOR NOT FOUND")) {
				t.Fatalf("the battery reported a skipped mutation:\n%s", out)
			}
			t.Logf("caught (exit %v):\n%s", runErr, lastLines(out, 6))
		})
	}
}

// lastLines trims a subprocess log to what identifies the failure.
func lastLines(out []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
