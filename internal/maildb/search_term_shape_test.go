package maildb

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A search that answers "no such message" about a message sitting in the store
// is the most expensive kind of wrong answer this package can give: the user's
// own mail is right there and the product denies it exists.
//
// THE GAP THIS CLOSES
// -------------------
// Search is a two-stage instrument. The inverted index narrows the candidates
// and matchesQuery makes the decision. That order is only sound if the narrow
// stage is a SUPERSET filter -- it may waste work, it may never decide. The
// index is keyed by whitespace-delimited tokens (tokenize = maximal non-space
// runs), but the query terms were handed to it whole:
//
//	tokenTerms := append(append([]string{}, q.All...), q.AnyOf...)
//	candidates = m.idx.PositionsContaining(tokenTerms)
//
// A term containing whitespace can never be a substring of a single token, so
// PositionsContaining returned an EMPTY candidate set, which the scan below
// reads as "the index proves no message matches" and `continue`s. matchesQuery
// -- the function that would have accepted the message by strings.Contains over
// the whole snippet -- was never called.
//
// MEASURED 2026-12-06 at 8f147cc, one store, one body
// ("the meeting is postponed until friday"), comparing what Search returned with
// what matchesQuery accepted on the same store:
//
//	query                                   Search()  matchesQuery()
//	All=[meeting]                                  1               1
//	All=[meeting is]     (a quoted phrase)         0               1
//	All=[postponed until friday]                   0               1
//	AnyOf=[alpha, beta gamma]                      0               1
//	All=[""]             (empty term)              1               2
//	All=[   ]            (whitespace term)         1               2
//
// Two directions of one mistake: a term WITH no matchable token was prefiltered
// to nothing, and a term with NO token at all ("" or "   ") was allowed to
// prefilter, which silently excluded every message the index holds no position
// for -- a whitespace-only body among them.
//
// WHY THE GUARDS ARE STATED AS COUNTS AND NOT AS STATUS TEXT. Each guard asks
// the same question the user asks -- "did you find my message?" -- and answers
// it by comparing Search's result count against matchesQuery's verdict on the
// same store. On the pre-fix tree the two disagree BY VALUE (0 versus 1), so
// the guard is load-bearing. The counter-arms keep it honest in the other
// direction: a query that genuinely matches nothing must still return nothing,
// and multi-term AND behaviour must not change.
//
// WHY THE MUTATION BATTERY IS THE CONTROL. indexTerms does not exist on the
// pre-fix tree, so a test naming it would fail to COMPILE there -- absence, not
// value, which this lane's rule rejects. The battery therefore runs the guards
// against the real pinned pre-fix source through `go test -overlay`, so nothing
// is written into the repository and the guards must go RED by assertion.

// The blob of internal/maildb/maildb.go as of 8f147cc, BEFORE this fix. A
// literal blob id, never `HEAD:` -- the module under test is the thing being
// pinned, and HEAD moves past the fix the moment it is committed.
const searchPrefixSHA = "46b6542342668ac82e82703bbc57d619b6850294"

// searchStore is the one fixture both the guards and their controls read: a
// real store on a temp dir, written through the real RecordMessage, so nothing
// is hand-built into a shape the production path cannot produce.
func searchStore(t *testing.T) *MailDB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "mail.json"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	at := time.Unix(1_700_000_000, 0)
	bodies := []struct{ session, txid, body string }{
		{"s1", "tx-meeting", "the meeting is postponed until friday"},
		{"s1", "tx-cargo", "cargo manifest signed at dawn"},
		{"s2", "tx-blank", "   "}, // whitespace-only body: no token at all
	}
	for i, b := range bodies {
		if err := db.RecordMessage(b.session, "peer-"+b.session, b.txid,
			at.Add(time.Duration(i)*time.Minute), []byte(b.body)); err != nil {
			t.Fatalf("record %s: %v", b.txid, err)
		}
	}
	return db
}

// exactCount is what the product's own decision function accepts for this query
// on this store -- the number Search is contractually required to return.
func exactCount(db *MailDB, q SearchQuery) int {
	n := 0
	for _, mm := range db.Messages() {
		if matchesQuery(mm, q) {
			n++
		}
	}
	return n
}

// -- guards: these FAIL on the pre-fix tree, by value ------------------------

func TestQuotedPhraseSearchFindsWhatTheExactMatcherAccepts(t *testing.T) {
	db := searchStore(t)
	queries := []struct {
		name string
		q    SearchQuery
	}{
		{"All term with a space (a quoted phrase on the command line)",
			SearchQuery{All: []string{"meeting is"}}},
		{"All term with two spaces",
			SearchQuery{All: []string{"postponed until friday"}}},
		{"AnyOf value carrying a space beside a plain one",
			SearchQuery{AnyOf: []string{"nonesuch", "cargo manifest"}}},
		{"space-carrying term with its words reversed in the query",
			SearchQuery{All: []string{"is meeting"}}},
	}
	for _, c := range queries {
		want := exactCount(db, c.q)
		got := len(db.Search(c.q))
		if got != want {
			t.Fatalf("%s: Search returned %d message(s) but the exact matcher "+
				"accepts %d on the same store -- the index prefilter decided a "+
				"match instead of narrowing candidates, so a message that is "+
				"right there reads as nonexistent", c.name, got, want)
		}
	}
}

func TestSearchOnATermWithNoTokenDoesNotPrefilterToNothing(t *testing.T) {
	db := searchStore(t)
	// A term that tokenizes to nothing is a substring of every snippet, so it
	// matches messages the index holds no positions for at all -- including the
	// whitespace-only body. Prefiltering such a query excludes exactly those.
	for _, term := range []string{"", "   ", "\t"} {
		q := SearchQuery{All: []string{term}}
		want := exactCount(db, q)
		got := len(db.Search(q))
		if got != want {
			t.Fatalf("All=[%q]: Search returned %d of the %d message(s) the exact "+
				"matcher accepts -- a term with no token cannot bound a candidate "+
				"set, but it was used as one, so the messages the index has no "+
				"position for (a body that is only whitespace) became unfindable",
				term, got, want)
		}
	}
}

// -- counter-arms: these must PASS on BOTH trees -----------------------------

func TestSearchStillFindsNothingWhenNothingMatches(t *testing.T) {
	db := searchStore(t)
	for _, q := range []SearchQuery{
		{All: []string{"zebra"}},
		{All: []string{"zebra stripes"}}, // a space-carrying term that matches too
		{AnyOf: []string{"zebra", "quagga"}},
	} {
		if got := db.Search(q); len(got) != 0 {
			t.Fatalf("query %+v returned %d hit(s) for text no message contains",
				q, len(got))
		}
	}
}

func TestSingleTermAndPhraseSearchAreUnchanged(t *testing.T) {
	db := searchStore(t)
	cases := []struct {
		q    SearchQuery
		want int
	}{
		{SearchQuery{All: []string{"meeting"}}, 1},
		{SearchQuery{All: []string{"meeting", "friday"}}, 1}, // AND across args
		{SearchQuery{All: []string{"meeting", "zebra"}}, 0},  // AND still excludes
		{SearchQuery{Phrase: "postponed until friday"}, 1},   // phrase path
		{SearchQuery{All: []string{"friday"}, Not: []string{"cargo"}}, 1},
		{SearchQuery{All: []string{"cargo"}, Not: []string{"cargo"}}, 0},
	}
	for _, c := range cases {
		if got := len(db.Search(c.q)); got != c.want {
			t.Fatalf("query %+v returned %d hit(s), want %d -- the fix must widen "+
				"the candidate set only, never change the matcher", c.q, got, c.want)
		}
	}
}

// -- the load-bearing control: the pinned pre-fix source ---------------------

// TestSearchPrefilterMutationsAreCaught runs the two guards above against the
// REAL pre-fix source, applied through `go test -overlay` so the repository is
// never written to. The guards must fail there; if either passes, it is not
// measuring the defect it claims to.
func TestSearchPrefilterMutationsAreCaught(t *testing.T) {
	if testing.Short() {
		t.Skip("mutation battery runs go test; skipped in -short")
	}

	src, err := exec.Command("git", "cat-file", "blob", searchPrefixSHA).Output()
	if err != nil {
		t.Fatalf("read pre-fix blob %s: %v -- a pin that cannot be loaded bounds "+
			"nothing, and this control must not degrade into a skip",
			searchPrefixSHA[:12], err)
	}
	if bytes.Contains(src, []byte("indexTerms")) {
		t.Fatalf("blob %s already carries the fix, so it is not the pre-fix tree "+
			"and this control measures the fixed code twice", searchPrefixSHA[:12])
	}
	if !bytes.Contains(src, []byte("PositionsContaining(tokenTerms)")) {
		t.Fatalf("blob %s does not contain the pre-fix call `PositionsContaining"+
			"(tokenTerms)`, so it is the wrong source and the guards below would "+
			"fail for a reason that has nothing to do with the defect",
			searchPrefixSHA[:12])
	}

	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("module root: %v", err)
	}
	target, err := filepath.Abs("maildb.go")
	if err != nil {
		t.Fatalf("maildb.go path: %v", err)
	}

	dir := t.TempDir()
	prefix := filepath.Join(dir, "maildb_prefix.go")
	if err := os.WriteFile(prefix, src, 0o644); err != nil {
		t.Fatalf("write pre-fix source: %v", err)
	}
	overlayPath := filepath.Join(dir, "overlay.json")
	overlay, err := json.Marshal(map[string]any{
		"Replace": map[string]string{target: prefix},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	if err := os.WriteFile(overlayPath, overlay, 0o644); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	const guards = "TestQuotedPhraseSearchFindsWhatTheExactMatcherAccepts|" +
		"TestSearchOnATermWithNoTokenDoesNotPrefilterToNothing"

	cmd := exec.Command("go", "test", "./internal/maildb/",
		"-run", guards, "-count=1", "-overlay", overlayPath)
	cmd.Dir = moduleRoot
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("the guards PASSED against the pre-fix source at %s, so neither "+
			"of them measures the defect it names.\noutput:\n%s",
			searchPrefixSHA[:12], lastLines(out, 40))
	}
	if bytes.Contains(out, []byte("build failed")) ||
		bytes.Contains(out, []byte("cannot find package")) {
		t.Fatalf("the pre-fix arm did not COMPILE, so it failed by absence rather "+
			"than by value:\n%s", lastLines(out, 40))
	}
	if !bytes.Contains(out, []byte("--- FAIL")) {
		t.Fatalf("the pre-fix arm failed without an assertion failing (a timeout, "+
			"a panic, or a harness error is not a measurement):\n%s",
			lastLines(out, 40))
	}
	t.Logf("guards caught the pre-fix source (exit %v):\n%s", runErr,
		lastLines(out, 24))
}

// lastLines trims a subprocess log to what identifies the failure.
func lastLines(out []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
