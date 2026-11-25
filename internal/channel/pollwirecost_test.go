package channel

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The page cap is stated in RESPONSE bytes, so it must be enforced in them.
//
// THE GAP THIS CLOSES
// -------------------
// MaxPollBytes is documented as a ceiling on what ONE poll may return -- the
// response the server writes. The paging fix charged `len(ln.Data)` plus the
// string fields instead, which is the DECODED size. A []byte field travels
// base64 inside JSON, 4 bytes out per 3 in, so every full page under-counted its
// own payload by a third and the stated ceiling was exceeded on every full page.
//
// MEASURED on the shipped defaults (MaxDataLen=4096) with a stated 100,000 B
// cap, one instrument both sides, 3,500 B payloads:
//
//      before  27 lines  charged 96,714 B (96.7%)   serialized 128,701 B (128.7%)
//      after   20 lines  charged 71,640 B (71.6%)   serialized  95,332 B ( 95.3%)
//
// 1.3307x expansion, so "within 3.3% of the cap" was really 28.7% OVER it.
//
// WHY THIS IS A THIRD INSTANCE OF ONE DEFECT
// ------------------------------------------
// 9106fc6 bounded the request body by a quantity derived from the decoded caps;
// fa97c35 bounded the poll by bytes that were still decoded. Each time the
// quantity named in the contract was not the quantity the code measured. The
// lesson is not "add a cap", it is "charge the unit you document".
//
// THE NEGATIVE CONTROL IS THE PRE-FIX TREE, NOT A MUTATION BATTERY
// ---------------------------------------------------------------
// Unlike the first paging fix, this defect IS expressible before the fix: the
// pre-fix tree has MaxPollBytes and a Poll, so these guards compile and FAIL
// there. Every assertion below goes through shipped surface only (Post, Poll,
// json.Marshal) and never names the helper the fix introduces, precisely so the
// file compiles on both trees and the pin can be seen red. A guard that dies on
// a missing symbol bounds nothing.

// wireCappedRoom builds a room of full-size ASCII payloads and returns the box.
// ASCII matters: base64's 4-in-3 expansion is what the old unit missed, and a
// payload that base64s to itself would hide the defect.
func wireCappedRoom(t *testing.T, cap int, lines int) *Box {
	t.Helper()
	b := pollBox(t, BoxConfig{MaxDataLen: 4096}, cap)
	t.Cleanup(b.Stop)
	payload := []byte(strings.Repeat("The quick brown fox. ", 150)) // 3000 B, ASCII
	for i := 0; i < lines; i++ {
		if _, err := b.Post("room", "sender-address", false, payload); err != nil {
			t.Fatalf("post %d: %v", i, err)
		}
	}
	return b
}

// onePollResponse returns the page and the exact bytes the handler writes.
func onePollResponse(t *testing.T, b *Box) (int, int) {
	t.Helper()
	page := b.Poll("room", 0)
	if len(page) == 0 {
		t.Fatal("poll returned no lines; a cap must not empty a full room")
	}
	wire, err := json.Marshal(page)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return len(page), len(wire)
}

func TestPollResponseNeverExceedsTheStatedCap(t *testing.T) {
	const cap = 100000
	b := wireCappedRoom(t, cap, 200)

	n, wire := onePollResponse(t, b)
	if wire > cap {
		t.Fatalf("one poll serialized to %d B, OVER the stated %d B cap by %d B (%.1f%%); "+
			"the cap is documented as a ceiling on the response, so it must be enforced "+
			"in response bytes -- %d lines returned",
			wire, cap, wire-cap, 100*float64(wire-cap)/float64(cap), n)
	}
}

func TestPollResponsePageIsActuallyFull(t *testing.T) {
	// TEETH. A cap that returned a single line would satisfy the guard above and
	// bound nothing useful: the point is a page as large as the ceiling allows,
	// so the response must come close to it.
	const cap = 100000
	b := wireCappedRoom(t, cap, 200)

	_, wire := onePollResponse(t, b)
	if wire < cap*8/10 {
		t.Fatalf("page used only %d B of a %d B cap (%.1f%%); a cap that "+
			"under-fills the page is a throughput regression dressed as a guard",
			wire, cap, 100*float64(wire)/float64(cap))
	}
}

func TestTheOldUnitUnderCountedTheWire(t *testing.T) {
	// Documents the defect class without naming the fix's helper: charge the
	// decoded fields the way the pre-fix code did and show that quantity is
	// smaller than what actually goes out. If this ever stops being true, base64
	// stopped expanding and the whole argument changes.
	const cap = 100000
	b := wireCappedRoom(t, cap, 200)

	page := b.Poll("room", 0)
	decoded := 0
	for _, ln := range page {
		decoded += len(ln.Data) + len(ln.Sender) + len(ln.Channel) + 64
	}
	wire, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	if decoded >= len(wire) {
		t.Fatalf("decoded charge %d B >= wire %d B; the pre-fix unit would not "+
			"have under-counted, so this file's premise is wrong", decoded, len(wire))
	}
	t.Logf("decoded %d B vs wire %d B (%.4fx expansion)", decoded, len(wire),
		float64(len(wire))/float64(decoded))
}

// CONTROL. A page cap must not become a truncation: a room small enough to fit
// must come back whole in ONE poll, so no line can be stranded by the cap.
func TestControlSmallRoomIsNotPaged(t *testing.T) {
	const cap = 100000
	b := wireCappedRoom(t, cap, 5)

	page := b.Poll("room", 0)
	if len(page) != 5 {
		t.Fatalf("a 5-line room returned %d lines under a %d B cap; the cap "+
			"truncated a room that fits", len(page), cap)
	}
}

// CONTROL. An unlimited cap returns everything, so the byte accounting is the
// only thing that can stop a page.
func TestControlUnlimitedCapReturnsEverything(t *testing.T) {
	b := pollBox(t, BoxConfig{MaxDataLen: 4096}, -1)
	t.Cleanup(b.Stop)
	payload := []byte(strings.Repeat("x", 3000))
	for i := 0; i < 40; i++ {
		if _, err := b.Post("room", "s", false, payload); err != nil {
			t.Fatalf("post %d: %v", i, err)
		}
	}
	if got := len(b.Poll("room", 0)); got != 40 {
		t.Fatalf("unlimited cap returned %d of 40 lines", got)
	}
}

// CONTROL. Draining under the enforced unit still yields every line exactly once,
// in order -- raising the per-line charge must not lose or duplicate a seq.
func TestControlDrainUnderTheWireUnitLosesNothing(t *testing.T) {
	const cap = 60000
	b := wireCappedRoom(t, cap, 120)

	seen := map[uint64]int{}
	var cursor uint64
	for pages := 0; ; pages++ {
		if pages > 1000 {
			t.Fatal("drain did not terminate")
		}
		page := b.Poll("room", cursor)
		if len(page) == 0 {
			break
		}
		for _, ln := range page {
			seen[ln.Seq]++
			if ln.Seq <= cursor && cursor != 0 {
				t.Fatalf("seq %d returned for cursor %d: not advancing", ln.Seq, cursor)
			}
			cursor = ln.Seq
		}
	}
	if len(seen) != 120 {
		t.Fatalf("drain saw %d distinct seqs of 120", len(seen))
	}
	for seq, n := range seen {
		if n != 1 {
			t.Fatalf("seq %d returned %d times", seq, n)
		}
	}
}

// A line whose own payload exceeds the page budget is still returned: refusing it
// would strand the cursor on a line the caller is entitled to read, which is a
// worse failure than a one-line page over budget. Pinned because raising the
// per-line charge makes that case much easier to hit.
func TestOversizedSingleLineIsStillReturned(t *testing.T) {
	b := pollBox(t, BoxConfig{MaxDataLen: 4096}, 1000) // cap far below one line
	t.Cleanup(b.Stop)
	payload := []byte(strings.Repeat("z", 4000))
	if _, err := b.Post("room", "s", false, payload); err != nil {
		t.Fatalf("post: %v", err)
	}
	page := b.Poll("room", 0)
	if len(page) != 1 {
		t.Fatalf("a line larger than the page cap returned %d lines; it must be "+
			"returned or the cursor stalls forever", len(page))
	}
}

var _ = time.Hour
