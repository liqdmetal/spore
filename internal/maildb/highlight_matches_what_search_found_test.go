// Package maildb: the highlighter marked by SPELLING, not by text.
//
// `Search` is case-insensitive by construction -- it folds both the query and
// the stored snippet with `strings.ToLower` (maildb.go:391/414) -- and the
// `mail search` command lowercases every bare token before it builds the
// query. `Highlight` did a plain `strings.ReplaceAll(s, t, ...)`, so it
// matched the raw snippet with the caller's spelling.
//
// MEASURED 2026-12-06 on the tree before this fix, storing
// "Meeting notes for Tuesday":
//
//	mail search meeting            -> 1 hit, rendered UNMARKED
//	mail search -phrase meeting    -> 1 hit, rendered UNMARKED
//	mail search -phrase Meeting    -> 1 hit, rendered MARKED
//
// So the tool said "here is your hit" and showed no hit, and whether it showed
// one depended on how the user capitalised the query rather than on what the
// stored mail says. `-phrase`'s own flag help promises "exact case-insensitive
// phrase": the search honours that promise and the highlighter broke it.
//
// Two more shapes measured the same run, both reachable from `mail search`
// because it appends `q.Phrase` to `q.All` unconditionally:
//
//	Highlight("dock", ["dock", "dock"])            -> "\x1e\x1edock\x1f\x1f"
//	Highlight("Meeting notes", ["meet","meeting"]) -> fragmented
//
// The first breaks the function's one documented contract: a caller splitting
// the result on \x1e gets an empty leading field. The second lets a shorter
// term claim a prefix of a longer one.
package maildb

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The pre-fix blob, pinned as a literal id. Never `HEAD:path`: a pin loaded
// from HEAD becomes the fix the moment the fix is committed, and the control
// then measures nothing. `git show <blob>:<path>` would fail too -- this id
// already names a blob, so a `:path` suffix is a TREE lookup ("bad object").
const prefixHighlightBlob = "868969ab9fb2190b7e81def6764d42a6b884d34c"

func newMail(t *testing.T, text string) *MailDB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "mail.json"))
	if err != nil {
		t.Fatalf("open mail db: %v", err)
	}
	if err := db.RecordMessage("s1", "alice", "t1", time.Unix(100, 0),
		[]byte(text)); err != nil {
		t.Fatalf("record message: %v", err)
	}
	return db
}

// marked reports whether the highlighter produced any mark at all, and the
// number of marks, so an arm can distinguish "no mark" from "every byte
// marked".
func marked(s string) (bool, int) {
	n := strings.Count(s, "\x1e")
	return n > 0, n
}

func TestAQueryTheSearchAcceptsIsTheQueryTheHighlighterMarks(t *testing.T) {
	// THE GUARD. The stored text is capitalised; the query the CLI builds is
	// lowercased. Before the fix the message was FOUND and rendered unmarked.
	db := newMail(t, "Meeting notes for Tuesday")

	const want = "Meeting notes for Tuesday"
	tokens := []string{"meeting"} // exactly what `mail search meeting` produces

	hits := db.Search(SearchQuery{All: tokens})
	if len(hits) != 1 {
		t.Fatalf("precondition: search found %d hits, want 1 -- the search side "+
			"must already work for this arm to measure the highlighter", len(hits))
	}
	got := db.Highlight(hits[0].Snippet, tokens)
	if ok, _ := marked(got); !ok {
		t.Fatalf("Search returned this message for the term %q and Highlight "+
			"marked nothing: %q -- the hit is invisible in its own context",
			tokens[0], got)
	}
	// The mark must reproduce the SENDER's spelling, not the query's. A
	// highlighter that rewrites the text to the query's case would pass a
	// bare "did it mark" check while corrupting what the user reads.
	if !strings.Contains(got, "\x1eMeeting\x1f") {
		t.Fatalf("the mark does not carry the stored spelling: %q", got)
	}
	if strings.Contains(got, "\x1emeeting\x1f") {
		t.Fatalf("the mark replaced the stored spelling with the query's: %q", got)
	}
	if stripMarks(got) != want {
		t.Fatalf("highlighting changed the text: %q, want %q", stripMarks(got), want)
	}
}

func TestAPhraseIsMarkedWhicheverCaseTheUserTyped(t *testing.T) {
	// `-phrase`'s help text promises "exact case-insensitive phrase". Two
	// spellings of one query must produce one picture.
	db := newMail(t, "Meeting notes for Tuesday")
	mixed, _ := marked(db.Highlight("Meeting notes for Tuesday", []string{"Meeting"}))
	lower, _ := marked(db.Highlight("Meeting notes for Tuesday", []string{"meeting"}))
	upper, _ := marked(db.Highlight("Meeting notes for Tuesday", []string{"MEETING"}))
	if !(mixed && lower && upper) {
		t.Fatalf("the same phrase marked differently by spelling: "+
			"Meeting=%v meeting=%v MEETING=%v", mixed, lower, upper)
	}
}

func TestARepeatedTermCannotProduceAnEmptyField(t *testing.T) {
	// `mail search dock -phrase dock` hands this function "dock" twice, and
	// the old ReplaceAll marked the same span twice: "\x1e\x1edock\x1f\x1f".
	// A caller splitting on \x1e -- this function's documented use -- gets an
	// empty leading field and, if it trusts the split, renders a blank line.
	db := newMail(t, "tie the boat at the dock")
	got := db.Highlight("tie the boat at the dock", []string{"dock", "dock"})
	ok, n := marked(got)
	if !ok {
		t.Fatalf("a repeated term marked nothing: %q", got)
	}
	if n != 1 {
		t.Fatalf("a repeated term produced %d marks, want 1: %q", n, got)
	}
	if strings.Contains(got, "\x1e\x1e") || strings.Contains(got, "\x1f\x1f") {
		t.Fatalf("the same span was marked twice: %q", got)
	}
	if fields := strings.Split(got, "\x1e"); len(fields) > 0 && fields[0] != "" {
		// Leading text before the first mark is fine and expected; the broken
		// shape is an EMPTY field between two marks, checked above.
		_ = fields
	}
}

func TestAShorterTermCannotFragmentALongerOne(t *testing.T) {
	// With both "meet" and "meeting" in play, whichever ran first won and
	// "Meeting" was marked as "Meet" + "ing".
	db := newMail(t, "Meeting notes")
	for _, terms := range [][]string{
		{"meet", "meeting"},
		{"meeting", "meet"},
	} {
		got := db.Highlight("Meeting notes", terms)
		if !strings.Contains(got, "\x1eMeeting\x1f") {
			t.Fatalf("terms %v fragmented the wider word: %q", terms, got)
		}
		// The broken shape is the SHORTER word marked on its own, leaving the
		// tail outside: "\x1eMeet\x1fing notes". My first version of this arm
		// asserted `"ing\x1f"` was absent, which is true of the CORRECT output
		// too ("Meeting" ends in "ing" right before the mark) -- a guard that
		// fails on the fixed tree. Assert the actual fragment.
		if strings.Contains(got, "\x1eMeet\x1f") || strings.Contains(got, "\x1emeet\x1f") {
			t.Fatalf("terms %v marked the short prefix instead of the whole "+
				"word: %q", terms, got)
		}
		if stripMarks(got) != "Meeting notes" {
			t.Fatalf("terms %v changed the text: %q", terms, stripMarks(got))
		}
	}
}

func TestAnUnmatchedTermStillReturnsTheTextUnchanged(t *testing.T) {
	// COUNTER-ARM. The old early return existed for a reason: a search that
	// matched nothing must not gain marks, and the snippet must come back
	// byte-identical so a caller can compare.
	db := newMail(t, "Meeting notes")
	for _, terms := range [][]string{nil, {}, {""}, {"zebra"}} {
		got := db.Highlight("Meeting notes", terms)
		if got != "Meeting notes" {
			t.Fatalf("terms %v changed a snippet with no match: %q", terms, got)
		}
	}
}

func stripMarks(s string) string {
	s = strings.ReplaceAll(s, "\x1e", "")
	return strings.ReplaceAll(s, "\x1f", "")
}

// ---------------------------------------------------------------------------
// NEGATIVE CONTROL
//
// The guards above only mean something if the PRE-FIX code fails them. This
// control executes the pinned pre-fix module for real, via `go test -overlay`,
// so the same assertions run against the old highlighter.
//
// It fails BY VALUE -- the pre-fix call returns an unmarked string and the
// guard's own message is what fails -- never by absence (a build error, a
// missing symbol or a skip would all be "the control measured nothing").
// ---------------------------------------------------------------------------

func TestControlThePrefixHighlighterMarksNothingForALowercasedHit(t *testing.T) {
	if testing.Short() {
		t.Skip("control shells out to go test; skipped only under -short, " +
			"never as a pass")
	}
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	dir := t.TempDir()
	prefix := filepath.Join(dir, "maildb.go")
	// `cat-file blob`, not `show <sha>:<path>`: this id already names a blob.
	blob, err := exec.Command("git", "-C", repo, "cat-file", "blob",
		prefixHighlightBlob).Output()
	if err != nil {
		t.Fatalf("the pinned pre-fix blob %s could not be read, so this control "+
			"measured NOTHING (a control failure, not a pass): %v",
			prefixHighlightBlob, err)
	}
	// The pin must still carry the pre-fix idiom. If it does not, the pin has
	// drifted to a fixed blob and the control would pass for the wrong reason.
	if !strings.Contains(string(blob), `s = strings.ReplaceAll(s, t, "\x1e"+t+"\x1f")`) {
		t.Fatalf("the pinned blob does not carry the pre-fix highlighter " +
			"(`strings.ReplaceAll(s, t, ...)`), so it cannot serve as a control")
	}
	if err := os.WriteFile(prefix, blob, 0o600); err != nil {
		t.Fatalf("write prefix module: %v", err)
	}
	target := filepath.Join(repo, "internal", "maildb", "maildb.go")
	overlayPath := filepath.Join(dir, "overlay.json")
	raw, err := json.Marshal(map[string]map[string]string{
		"Replace": {target: prefix},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	if err := os.WriteFile(overlayPath, raw, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	// Only the value guard is selected, so this control cannot recurse into
	// itself (its own name does not match this -run pattern).
	cmd := exec.Command("go", "test", "./internal/maildb/",
		"-run", "^TestAQueryTheSearchAcceptsIsTheQueryTheHighlighterMarks$",
		"-count=1", "-overlay", overlayPath)
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	if runErr == nil {
		t.Fatalf("the PRE-FIX highlighter PASSED the case guard, so the guard "+
			"does not measure the defect:\n%s", text)
	}
	// The failure must be the guard's own assertion, by value. Anything else
	// (build failure, missing package) is a control that measured nothing and
	// must be reported as such rather than counted as a pass.
	if !strings.Contains(text, "marked nothing") &&
		!strings.Contains(text, "hit is invisible") {
		t.Fatalf("the pre-fix run failed for some other reason, so this control "+
			"did not measure the defect:\n%s", text)
	}
	t.Logf("control OK: the pre-fix highlighter fails the case guard by value "+
		"(blob %s)", prefixHighlightBlob)
}
