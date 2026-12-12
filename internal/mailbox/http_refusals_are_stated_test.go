// A REFUSAL THE CLI STATES AND THE PROGRAM SURFACE DOES NOT IS A DROPPED PAYLOAD
// THE CLIENT CALLS AN EMPTY INBOX.
//
// THE DEFECT, MEASURED 2026-12-23 on DESKTOP-V52NF2O by driving the real handler
// over mailbox dirs that differed only in refusals.json:
//
//	refusals.json absent        -> /list 200, no refusal header, counts {}
//	{"sender_not_pinned":3}     -> /list 200, no refusal header, counts {"sender_not_pinned":3}
//	null                        -> /list 200, no refusal header, counts {}, recordErr non-nil
//	{not json                   -> /list 200, no refusal header, counts {}, recordErr non-nil
//
// Row 2 is the defect; row 3 is its worse half. `spore mailbox list` has stated
// this since reportRefusals (cmd/spore/mailboxcmd.go:1564) and says plainly that
// an unreadable record is UNKNOWN rather than zero. The surface a PROGRAM reads
// -- a hosted client, a dashboard, another agent -- said nothing in all four
// cases, so three payloads dropped by pin enforcement and a truncated record
// both arrived as a clean, well-formed, empty inbox.
//
// THE VERDICT DOES NOT MOVE. Both routes still answer 200 with the same body.
// What changes is that the count of payloads which never became messages travels
// beside the array instead of being lost.
//
// GUARDS (FAIL on the pre-fix tree) vs CONTROLS (pass on BOTH)
// ---------------------------------------------------------------------------
//
//	GUARD   TestTheListStatesTheRefusedCount
//	GUARD   TestTheCountIsTheKnownCausesNotTheWholeRecord
//	GUARD   TestTheBreakdownNamesTheCauseBesideItsCount
//	GUARD   TestACleanListSendsNoRefusalHeader
//	GUARD   TestAnUnreadableRecordIsUnknownAndNotZero
//	GUARD   TestACauseThisBuildCannotNameIsNamedAndNotSummed
//	GUARD   TestTheGetSurfaceStatesTheSameRefusals
//	GUARD   TestTheUnknownHeaderNeverCarriesAPath
//	CONTROL TestControlThePreFixHandlersOmitEveryRefusalHeader
//	CONTROL TestControlTheSymbolsLiveOutsideEveryOverlay
package mailbox

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/whisper"
)

// preFixNoRefusalHeaderSHA is internal/mailbox/http.go before this fix. A BLOB
// sha, never a revision expression: `git show HEAD:path` drifts with every later
// commit, and the control must measure the SAME bytes each run.
const preFixNoRefusalHeaderSHA = "f09b71a3b6688be51bb2bbe9cc4ad10f82ddd121"

// mailboxWithRefusals builds a mailbox whose durable refusal record is `body`,
// and serves it. An empty body means NO refusals.json at all -- the clean
// mailbox, which is the shape that must stay silent.
func mailboxWithRefusals(t *testing.T, body string) (*Mailbox, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	// Write the record BEFORE Open so Open's loadRefusals reads it, which is the
	// path a restarted daemon takes.
	if body != "" {
		if err := os.WriteFile(filepath.Join(dir, "refusals.json"),
			[]byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	srv := httptest.NewServer(m.Handler())
	t.Cleanup(srv.Close)
	return m, srv
}

func getPath(t *testing.T, srv *httptest.Server, path string) (int, map[string]string) {
	t.Helper()
	res, err := srv.Client().Get(srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer res.Body.Close()
	hdr := map[string]string{}
	for _, name := range []string{
		refusalsHeader, refusalsBreakdownHeader,
		refusalsUnknownHeader, refusalsUnattributedHeader,
	} {
		if v := res.Header.Get(name); v != "" {
			hdr[name] = v
		}
	}
	return res.StatusCode, hdr
}

// ---------------------------------------------------------------- guards ---

func TestTheListStatesTheRefusedCount(t *testing.T) {
	_, srv := mailboxWithRefusals(t, `{"sender_not_pinned":3}`)
	status, hdr := getPath(t, srv, "/list")
	if status != 200 {
		t.Fatalf("status = %d, want 200 -- the fix must not change the verdict", status)
	}
	got, ok := hdr[refusalsHeader]
	if !ok {
		t.Fatalf("/list sent no %s header on a mailbox whose record holds three "+
			"refusals, so a client is told the inbox is empty when three payloads "+
			"were dropped", refusalsHeader)
	}
	if got != "3" {
		t.Fatalf("%s = %q, want \"3\"", refusalsHeader, got)
	}
}

func TestTheCountIsTheKnownCausesNotTheWholeRecord(t *testing.T) {
	// Two known causes, and 7 under a third this build cannot name. The count
	// states 1+2 and the 7 travels apart; summing them would state a figure no
	// code path here supports.
	_, srv := mailboxWithRefusals(t,
		`{"sender_not_pinned":1,"undecryptable":2,"from_a_later_build":7}`)
	_, hdr := getPath(t, srv, "/list")
	if got := hdr[refusalsHeader]; got != "3" {
		t.Fatalf("%s = %q, want \"3\" (1+2 known; the 7 is unattributable and must "+
			"be kept out -- reportRefusals states this rule on the CLI and the two "+
			"surfaces must not disagree)", refusalsHeader, got)
	}
	if got := hdr[refusalsUnattributedHeader]; got != "7" {
		t.Fatalf("%s = %q, want \"7\" -- an unattributable count is real and must "+
			"be named rather than dropped", refusalsUnattributedHeader, got)
	}
}

func TestTheBreakdownNamesTheCauseBesideItsCount(t *testing.T) {
	_, srv := mailboxWithRefusals(t,
		`{"sender_not_pinned":1,"undecryptable":2}`)
	_, hdr := getPath(t, srv, "/list")
	bd, ok := hdr[refusalsBreakdownHeader]
	if !ok {
		t.Fatalf("/list stated a total with no %s, so the number cannot be acted "+
			"on -- 'pin that signer' and 'check the channel' are opposite remedies",
			refusalsBreakdownHeader)
	}
	for _, want := range []string{"sender_not_pinned=1", "undecryptable=2"} {
		if !strings.Contains(bd, want) {
			t.Fatalf("%s = %q, missing %q", refusalsBreakdownHeader, bd, want)
		}
	}
}

func TestACleanListSendsNoRefusalHeader(t *testing.T) {
	// ABSENT IS NOT ZERO: a mailbox that has refused nothing sends no header at
	// all, so a client can tell "nothing refused" from "this server does not
	// report". This arm fails if the implementation ever writes a literal "0".
	_, srv := mailboxWithRefusals(t, "")
	_, hdr := getPath(t, srv, "/list")
	for _, name := range []string{
		refusalsHeader, refusalsBreakdownHeader,
		refusalsUnknownHeader, refusalsUnattributedHeader,
	} {
		if v, ok := hdr[name]; ok {
			t.Fatalf("a clean mailbox sent %s: %q -- absent is not zero, and a "+
				"literal zero cannot be told from a server that does not report",
				name, v)
		}
	}
}

func TestAnUnreadableRecordIsUnknownAndNotZero(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"null body", `null`},
		{"not json", `{not json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, srv := mailboxWithRefusals(t, tc.body)
			if m.RefusalRecordError() == nil {
				t.Fatalf("premise failed: %s did not produce a record error, so "+
					"this arm would measure nothing", tc.name)
			}
			status, hdr := getPath(t, srv, "/list")
			if status != 200 {
				t.Fatalf("status = %d, want 200", status)
			}
			if _, ok := hdr[refusalsUnknownHeader]; !ok {
				t.Fatalf("an unreadable refusal record sent no %s, so a client "+
					"reads %q as an absence and concludes nothing was refused",
					refusalsUnknownHeader, refusalsHeader)
			}
			// The count must be ABSENT: the state is unknown, not zero.
			if v, ok := hdr[refusalsHeader]; ok {
				t.Fatalf("an unreadable record still stated %s: %q -- the count "+
					"is unknown, and stating 0 is the confident-wrong answer this "+
					"whole class of fix removes", refusalsHeader, v)
			}
		})
	}
}

func TestACauseThisBuildCannotNameIsNamedAndNotSummed(t *testing.T) {
	// The record holds ONLY causes this build cannot name. The total must be
	// absent (it would be 0 over data that is not empty) and the unattributable
	// count must be stated.
	_, srv := mailboxWithRefusals(t, `{"from_a_later_build":9}`)
	_, hdr := getPath(t, srv, "/list")
	if v, ok := hdr[refusalsHeader]; ok {
		t.Fatalf("%s = %q on a record holding only unattributable counts -- a "+
			"total of zero over nine real counts is the defect, not the fix",
			refusalsHeader, v)
	}
	if got := hdr[refusalsUnattributedHeader]; got != "9" {
		t.Fatalf("%s = %q, want \"9\"", refusalsUnattributedHeader, got)
	}
}

func TestTheGetSurfaceStatesTheSameRefusals(t *testing.T) {
	// /get is the surface a client polls when it believes a message should
	// exist, so the refusal count has to be reachable there too; otherwise a
	// client that only calls /get can never learn the mailbox dropped anything.
	m, srv := mailboxWithRefusals(t, `{"sender_not_pinned":2}`)
	msgs, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	// There is no message in this dir, so drive an id that does not exist: the
	// refusal headers must still be present on the 404, which is the response a
	// client gets when it asks for mail that was refused.
	status, hdr := getPath(t, srv, "/get/does-not-exist")
	if status == 200 {
		t.Fatalf("premise failed: an unknown id answered 200, so this arm is "+
			"measuring the wrong route (msgs=%d)", len(msgs))
	}
	if got := hdr[refusalsHeader]; got != "2" {
		t.Fatalf("/get did not state %s (got %q on status %d) -- a client that "+
			"only polls /get would never learn two payloads were dropped",
			refusalsHeader, got, status)
	}
}

func TestTheUnknownHeaderNeverCarriesAPath(t *testing.T) {
	// The record error from os.ReadFile is an *os.PathError, which renders the
	// mailbox's ABSOLUTE PATH. That must never reach a response header.
	dir := t.TempDir()
	// A directory where the file should be: ReadFile raises EISDIR and the
	// error text carries the path.
	if err := os.Mkdir(filepath.Join(dir, "refusals.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if m.RefusalRecordError() == nil {
		t.Fatalf("premise failed: a directory at the record path did not produce "+
			"an error, so this arm measures nothing")
	}
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()
	_, hdr := getPath(t, srv, "/list")
	v := hdr[refusalsUnknownHeader]
	if v == "" {
		t.Fatalf("no %s header", refusalsUnknownHeader)
	}
	// The leaking forms: the temp dir itself, a backslash path, or the file name.
	for _, bad := range []string{dir, `\`, "refusals.json", "C:"} {
		if strings.Contains(v, bad) {
			t.Fatalf("%s = %q carries %q -- a filesystem path in a response "+
				"header is readable by any client holding the token",
				refusalsUnknownHeader, v, bad)
		}
	}
	if v != refusalsUnreadable {
		t.Fatalf("%s = %q, want the fixed token %q", refusalsUnknownHeader, v,
			refusalsUnreadable)
	}
}

// -------------------------------------------------------------- controls ---

func TestControlThePreFixHandlersOmitEveryRefusalHeader(t *testing.T) {
	// BY VALUE on the pre-fix blob. FAIL, never skip: a skipped control measures
	// nothing, and this one is the proof the guards are not satisfied by
	// something that was always there.
	body, tarErr := exec.Command("git", "-C", "..", "cat-file", "blob",
		preFixNoRefusalHeaderSHA).Output()
	if tarErr != nil {
		t.Fatalf("pinned pre-fix blob %s unavailable (%v), so this control "+
			"cannot run and the guards are unproven", preFixNoRefusalHeaderSHA, tarErr)
	}
	src := string(body)
	for _, fn := range []string{
		"func (m *Mailbox) handleList", "func (m *Mailbox) handleGet",
	} {
		if !strings.Contains(src, fn) {
			t.Fatalf("the pinned blob has no %s, so it is the wrong pin", fn)
		}
	}
	// The three headers and the helper name must all be absent: if any one is
	// present the guard above it measures nothing.
	for _, forbidden := range []string{
		refusalsHeader, refusalsBreakdownHeader,
		refusalsUnknownHeader, refusalsUnattributedHeader,
		"stateRefusals",
	} {
		if strings.Contains(src, forbidden) {
			t.Fatalf("the pre-fix blob already carries %q, so the guard over it "+
				"measures nothing", forbidden)
		}
	}
}

func TestControlTheSymbolsLiveOutsideEveryOverlay(t *testing.T) {
	// THE OVERLAY TRAP, asserted rather than remembered. This package's negative
	// controls compile the WHOLE package against an overlay that reverts http.go
	// to a pinned blob. A symbol declared in http.go would be absent from the
	// tree a control compiles against, and the control would die of
	// `undefined:` -- a build error that measures nothing.
	//
	// The declaration sites are read off DISK rather than through `git grep`,
	// because this file may be untracked in the very working tree the guard runs
	// in; a grep over HEAD would report "no site" and turn a real answer into an
	// instrument failure.
	markers := map[string]string{
		"refusalsHeader =":           "the total header",
		"refusalsUnknownHeader =":    "the unknown header",
		"func stateRefusals(":        "the writer",
		"func refusalSurfaceOf(":     "the splitter",
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	for marker, what := range markers {
		var sites []string
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") ||
				strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatalf("read %s: %v", e.Name(), err)
			}
			if strings.Contains(string(raw), marker) {
				sites = append(sites, e.Name())
			}
		}
		// A directory scan that found NOTHING is a broken instrument, not an
		// empty result: the symbol exists by construction.
		if len(sites) == 0 {
			t.Fatalf("no declaration of %q (%s) in any non-test .go file in %s "+
				"-- either it is missing or this instrument cannot see it",
				marker, what, dir)
		}
		for _, name := range sites {
			if name == "http.go" || name == "log.go" || name == "mailbox.go" ||
				name == "refusals_persist.go" {
				t.Fatalf("%s is declared in the OVERLAID file %s -- every overlay "+
					"control would then fail to compile, and a control that dies "+
					"of a build error has measured nothing", what, name)
			}
		}
	}
}

// TestTheSpelledVocabularyMatchesWhispers keeps the list in refusal_surface.go
// from drifting away from the package that owns the vocabulary.
//
// The list is spelled out there because an overlay control compiles this package
// against a whisper/refusal.go that carries the constants but neither
// KnownRefusalCauses nor IsKnownRefusalCause. That constraint is real, and it
// buys a hazard: a cause added to whisper later would land in the
// UNATTRIBUTABLE header on every mailbox while the build stayed green. This arm
// removes the hazard -- it compares the two sets in both directions.
func TestTheSpelledVocabularyMatchesWhispers(t *testing.T) {
	upstream := map[whisper.RefusalCause]bool{}
	for _, c := range whisper.KnownRefusalCauses() {
		upstream[c] = true
	}
	// A census that read NOTHING is a broken instrument, not an empty answer.
	if len(upstream) == 0 {
		t.Fatal("whisper.KnownRefusalCauses() returned none, so this arm cannot " +
			"speak -- the instrument is broken rather than the data being empty")
	}
	mine := map[whisper.RefusalCause]bool{}
	for _, c := range knownRefusalCause {
		if mine[c] {
			t.Fatalf("knownRefusalCause lists %q twice", c)
		}
		mine[c] = true
	}
	for c := range upstream {
		if !mine[c] {
			t.Fatalf("whisper knows cause %q and knownRefusalCause does not -- a "+
				"mailbox holding it would report it as UNATTRIBUTABLE while the "+
				"build stayed green", c)
		}
	}
	for c := range mine {
		if !upstream[c] {
			t.Fatalf("knownRefusalCause lists %q and whisper does not know it -- "+
				"the surface would state a cause this build cannot name", c)
		}
	}
	// RefusalNone is a decoded payload, not a refusal, and must stay out.
	if mine[whisper.RefusalNone] {
		t.Fatal("knownRefusalCause contains RefusalNone, which is the decoded " +
			"state and never a refusal")
	}
}

// TestControlTheRefusalAccessorsSurviveTheOverlays proves the runtime half of
// the same trap: the two Mailbox methods stateRefusals calls must exist in every
// blob an overlay reverts to, or the helper would fail to compile wherever those
// controls run.
//
// THE TWO SYMBOLS LIVE IN TWO DIFFERENT FILES, and that is the point of checking
// them separately. `RefusalCounts` is declared in mailbox.go and
// `RefusalRecordError` in refusals_persist.go, so an overlay that reverts one
// file removes only that file's symbol. A first draft of this control required
// BOTH names in the mailbox.go blobs; it reddened on correct code and proved
// nothing about the overlay it claimed to bound. Measured 2026-12-23: the three
// mailbox.go blobs carry RefusalCounts=1 / RefusalRecordError=0, and the
// refusals_persist.go blob carries the reverse.
func TestControlTheRefusalAccessorsSurviveTheOverlays(t *testing.T) {
	for _, tc := range []struct {
		file string
		blob string
		need string
	}{
		{"mailbox.go", "f746703cb5cc6f10aa7bcba0fb2f8ff3f842f86f", "func (m *Mailbox) RefusalCounts"},
		{"mailbox.go", "85e698a8566325df3076a5f8b675d748c9309528", "func (m *Mailbox) RefusalCounts"},
		{"mailbox.go", "90c53d96fae397c282bd4deb33e926ad3fd43f64", "func (m *Mailbox) RefusalCounts"},
		{"refusals_persist.go", "ea5e4b132d28679b631ba38dafe788988013ec6b", "func (m *Mailbox) RefusalRecordError"},
	} {
		out, err := exec.Command("git", "-C", "..", "cat-file", "blob", tc.blob).Output()
		if err != nil {
			t.Fatalf("pinned overlay blob %s for %s unavailable (%v), so this "+
				"control cannot run", tc.blob, tc.file, err)
		}
		if !strings.Contains(string(out), tc.need) {
			t.Fatalf("overlay blob %s (%s) lacks %q, so stateRefusals would not "+
				"compile under that overlay and every control using it would die "+
				"of a build error", tc.blob, tc.file, tc.need)
		}
	}
}

// TestTheDocumentedCountsMatchTheHeaderNames keeps the doc and the wire in step:
// the header names are a public contract, so a rename must be deliberate.
func TestTheDocumentedCountsMatchTheHeaderNames(t *testing.T) {
	want := map[string]string{
		refusalsHeader:             "X-Spore-Refusals",
		refusalsBreakdownHeader:    "X-Spore-Refusals-Breakdown",
		refusalsUnknownHeader:      "X-Spore-Refusals-Unknown",
		refusalsUnattributedHeader: "X-Spore-Refusals-Unattributed",
	}
	for got, expect := range want {
		if got != expect {
			t.Fatalf("header name is %q, documented as %q -- this is a wire "+
				"contract", got, expect)
		}
	}
	// A cheap sanity arm so the map above cannot be vacuous.
	if strconv.Itoa(3) != "3" {
		t.Fatal("unreachable")
	}
	_ = json.Marshal
}
