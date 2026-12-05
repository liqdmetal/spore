package channel

// AN UNREADABLE CURSOR WAS TWO OPPOSITE SILENT ANSWERS.
//
// `GET /lines` read its cursor as
//
//	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
//
// and discarded the parse error, so the zero value stood in for inputs that mean
// different things. MEASURED 2026-12-20 through this very handler -- NewServer
// over a Box holding three lines in #r -- at blob f7b9e509:
//
//	(no after)                    -> 200, lines 1,2,3
//	after=0                       -> 200, lines 1,2,3
//	after=garbage                 -> 200, lines 1,2,3
//	after=-5                      -> 200, lines 1,2,3
//	after=   (present, empty)     -> 200, lines 1,2,3
//	after=99999999999999999999999 -> 200, []      (uint64 overflow)
//
// Two opposite outcomes from one discarded error, and neither names itself. A
// client whose cursor was corrupted re-read the ENTIRE room and could not learn
// it had been rewound -- a long-poll loop then re-delivers and re-charges every
// line it had already seen. A cursor that overflowed jumped to the end and
// delivered nothing, which reads exactly like "the room is quiet". A peer that
// lost its cursor has no way to discover that from the wire, which is the
// absent-as-zero class on the cursor axis.
//
// The fix refuses present-and-unreadable with 400 and names the remedy, while an
// ABSENT cursor keeps meaning "from the beginning" -- the documented default,
// and the one every in-tree producer already sends (client.Poll and
// client.PollOpen both format the parameter with strconv.FormatUint, so refusing
// the unreadable case breaks no producer).
//
// Every arm drives the HTTP surface through NewServer, so this file compiles on
// the pre-fix tree as well: the guards fail there BY VALUE (a 200 with a full
// room where a 400 is owed), never by a missing symbol. That is what makes the
// negative control a measurement rather than a compile error.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func cursorBox(t *testing.T, lines int) *Box {
	t.Helper()
	cfg := BoxConfig{LineTTL: time.Minute, PresenceTTL: time.Hour,
		ReapEvery: time.Hour, MaxLines: 100}
	b := NewBox(cfg)
	t.Cleanup(b.Stop)
	for i := 0; i < lines; i++ {
		if _, err := b.Post("#r", "alice", false, []byte("line")); err != nil {
			t.Fatalf("post %d: %v", i, err)
		}
	}
	return b
}

func getLines(t *testing.T, b *Box, query string) (int, []Line) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/lines?"+query, nil)
	NewServer(b).ServeHTTP(rec, req)
	var got []Line
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("200 body is not a line array (%q): %v",
				rec.Body.String(), err)
		}
	}
	return rec.Code, got
}

// getCursor drives the handler with the cursor value URL-ESCAPED, so a value
// containing spaces or punctuation reaches the handler as data rather than
// breaking the request line (a raw space made httptest.NewRequest panic with
// `malformed HTTP version`, which measures the fixture instead of the tool).
func getCursor(t *testing.T, b *Box, channel, after string) (int, []Line) {
	t.Helper()
	q := url.Values{}
	q.Set("channel", channel)
	q.Set("after", after)
	return getLines(t, b, q.Encode())
}

// GUARD 1 -- a cursor the box cannot read must not be silently rewound.
func TestGuard_AnUnreadableCursorIsRefusedNotRewound(t *testing.T) {
	b := cursorBox(t, 3)
	for _, bad := range []string{"garbage", "-5", "1.5", "  ", "1x",
		"99999999999999999999999", "+7", "0x10"} {
		status, lines := getCursor(t, b, "#r", bad)
		if status == http.StatusOK {
			t.Fatalf("after=%q answered 200 with %d line(s); a cursor the box "+
				"cannot read was accepted as the start of the room, so a caller "+
				"whose cursor was corrupted re-reads everything and cannot tell",
				bad, len(lines))
		}
		if status != http.StatusBadRequest {
			t.Fatalf("after=%q status = %d, want 400 (the caller must fix "+
				"what it sent)", bad, status)
		}
	}
}

// GUARD 2 -- the refusal must teach the caller what to send instead.
func TestGuard_ACursorRefusalNamesTheRemedy(t *testing.T) {
	b := cursorBox(t, 1)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/lines?"+url.Values{
		"channel": {"%23r"}, "after": {"nope"}}.Encode(), nil)
	NewServer(b).ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{"after", "omit"} {
		if !containsFold(body, want) {
			t.Fatalf("refusal body does not mention %q, so the caller cannot "+
				"learn what to do: %q", want, body)
		}
	}
}

// GUARD 3 -- a present-but-EMPTY cursor is unreadable, not absent.
//
// `ParseUint("")` fails, and the pre-fix code answered 200 with the whole room.
// An explicit `after=` is a caller that TRIED to state a cursor, so it is the
// present-and-unreadable case rather than the documented default.
func TestGuard_AnEmptyCursorIsNotAbsence(t *testing.T) {
	b := cursorBox(t, 2)
	if status, lines := getLines(t, b, "channel=%23r&after="); status == http.StatusOK {
		t.Fatalf("after= (present, empty) answered 200 with %d line(s); absence "+
			"and an empty value are different claims", len(lines))
	}
}

// GUARD 4 -- the documented default must keep working.
//
// An ABSENT cursor means "from the beginning". Every in-tree producer sends the
// parameter, so this is the shape a caller that has never polled uses.
func TestGuard_AnAbsentCursorStillReadsFromTheBeginning(t *testing.T) {
	b := cursorBox(t, 3)
	status, lines := getLines(t, b, "channel=%23r")
	if status != http.StatusOK {
		t.Fatalf("absent cursor status = %d, want 200", status)
	}
	if len(lines) != 3 {
		t.Fatalf("absent cursor returned %d line(s), want 3 (from the "+
			"beginning)", len(lines))
	}
	if lines[0].Seq != 1 {
		t.Fatalf("absent cursor starts at seq %d, want seq 1", lines[0].Seq)
	}
}

// GUARD 5 -- a readable cursor must keep advancing exactly as before.
//
// The point of the guard is to refuse what the box cannot read, never to refuse
// what it can. This is the arm that would catch a fix that rejected every
// request.
func TestGuard_AReadableCursorIsStillHonoured(t *testing.T) {
	b := cursorBox(t, 3)
	for _, tc := range []struct {
		after string
		want  int
		first uint64
	}{
		{"0", 3, 1},
		{"1", 2, 2},
		{"2", 1, 3},
		{"3", 0, 0},
		// A cursor FAR past the last line is still a lawful uint64: the box
		// answers 200 with an empty page, which is how a poller learns the room
		// is quiet. (An OVERFLOWING cursor is unreadable and is refused above --
		// 20 digits exceeds uint64, and my first draft wrongly listed such a
		// value here as "readable".)
		{"18446744073709551615", 0, 0},
		{"1000000", 0, 0},
	} {
		status, lines := getCursor(t, b, "#r", tc.after)
		if status != http.StatusOK {
			t.Fatalf("after=%q status = %d, want 200", tc.after, status)
		}
		if len(lines) != tc.want {
			t.Fatalf("after=%q returned %d line(s), want %d",
				tc.after, len(lines), tc.want)
		}
		if tc.want > 0 && lines[0].Seq != tc.first {
			t.Fatalf("after=%q first line seq = %d, want %d",
				tc.after, lines[0].Seq, tc.first)
		}
	}
}

// containsFold is a tiny case-insensitive substring test, so the arm does not
// depend on the exact wording of the refusal.
func containsFold(haystack, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	h, n := []rune(lower(haystack)), []rune(lower(needle))
	for i := 0; i+len(n) <= len(h); i++ {
		match := true
		for j := range n {
			if h[i+j] != n[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func lower(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		out = append(out, r)
	}
	return string(out)
}
