// THE REFUSAL COUNT SAT BESIDE THREE HEADERS THAT DESCRIBE ONE READ, AND IT
// DESCRIBED THE RECORD'S WHOLE LIFE.
//
// THE DEFECT, MEASURED 2026-12-13 on DESKTOP-V52NF2O at HEAD 98c879d
// --------------------------------------------------------------------------
// `stateRefusals` published its figures with this contract, in its own comment:
//
//      Called AFTER the read that produced the body, for the same reason the
//      skip and undated counts are: the counts describe this response and not
//      a previous one.
//
// That is true of the skip and undated counters beside it and false of this one.
// log.go's readAllSplit zeroes `l.corrupt` on every pass, so the skip count is
// recomputed per read; `RefusalCounts()` reads a DURABLE record that Open() loads
// from refusals.json and recordRefusal() increments into that file. Nothing
// resets it. Driven for real, over ONE unchanged mailbox dir holding
// `{"sender_not_pinned":3}`:
//
//      read 0  ->  X-Spore-Refusals: 3
//      read 1  ->  X-Spore-Refusals: 3      (nothing was refused in between)
//
// and across a restart in the same dir:
//
//      Open 1, one refusal  ->  {sender_not_pinned: 1}
//      Open 2, no refusals  ->  {sender_not_pinned: 1}      <- continues
//      Open 2, one more     ->  {sender_not_pinned: 2}
//      refusals.json        ->  {"sender_not_pinned":2}
//
// WHY THAT MATTERS RATHER THAN BEING A WORDING NIT. A polling client reads
// "3 refused" on every response and cannot tell a standing total it has already
// acted on from three payloads dropped since its last ask. The two have opposite
// responses -- one is a re-alert for mail already accounted for, the other is new
// loss -- and the surface gave the client no way to choose. That is the same
// ABSENT-vs-ZERO family this package removes everywhere else, one level up: the
// count is TRUE, and what was missing was the PERIOD it is true over.
//
// Mailbox's own accessor docstring said "since this mailbox was opened", which
// the restart measurement above also falsifies -- it is the lifetime of the
// DIRECTORY. So two comments in two files disagreed about the same number, and
// neither matched the bytes on disk.
//
// THE FIX states the basis on the wire (X-Spore-Refusals-Basis:
// durable-lifetime) rather than making the count per-response: a per-response
// refusal count would be a LIE in the other direction, since nothing recomputes
// it and most responses would carry a bare 0 over a mailbox that has dropped
// plenty. A separate header is the house answer next door -- the undated
// retention mode is published beside its count for exactly this reason.
//
// GUARDS (FAIL on the pre-fix tree) vs CONTROLS (pass on BOTH)
// ---------------------------------------------------------------------------
//
//      GUARD   TestTheListStatesTheBasisOfItsRefusalCount
//      GUARD   TestTheGetSurfaceStatesTheSameBasis
//      GUARD   TestTheBasisIsTheDurableLifetimeNotThisResponse
//      GUARD   TestAnUnattributedCountAlsoStatesItsBasis
//      GUARD   TestTheAccessorSaysLifetimeNotSinceOpened
//      CONTROL TestACleanListSendsNoBasisHeader
//      CONTROL TestTwoReadsRepublishTheSameCount
//      CONTROL TestControlThePreFixSurfaceStatesNoBasis
//      CONTROL TestControlTheBasisSymbolsLiveOutsideEveryOverlay
package mailbox

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// preFixNoBasisSHA is internal/mailbox/refusal_surface.go BEFORE this fix. A
// BLOB sha, never a revision expression: `git show HEAD:path` drifts with every
// later commit, and the control must measure the same bytes each run.
const preFixNoBasisSHA = "1ef87b9e9f7a345fe92666b6d7c817da062086c4"

// mailboxServingRefusals is mailboxWithRefusals without touching the existing
// helper's header list: this pin reads the basis header too, and the neighbouring
// file's getPath enumerates a fixed set.
func mailboxServingRefusals(t *testing.T, body string) *httptest.Server {
	t.Helper()
	dir := t.TempDir()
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
	return srv
}

// getHeaders drives one GET and returns every header this pin cares about.
func getHeaders(t *testing.T, srv *httptest.Server, path string) (int, map[string]string) {
	t.Helper()
	res, err := srv.Client().Get(srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer res.Body.Close()
	hdr := map[string]string{}
	for _, name := range []string{
		refusalsHeader, refusalsBreakdownHeader, refusalsUnknownHeader,
		refusalsUnattributedHeader, refusalsBasisHeader, skippedLinesHeader,
	} {
		if v := res.Header.Get(name); v != "" {
			hdr[name] = v
		}
	}
	return res.StatusCode, hdr
}

// ---------------------------------------------------------------- guards ---

func TestTheListStatesTheBasisOfItsRefusalCount(t *testing.T) {
	srv := mailboxServingRefusals(t, `{"sender_not_pinned":3}`)
	status, hdr := getHeaders(t, srv, "/list")
	if status != 200 {
		t.Fatalf("status = %d, want 200 -- the fix must not change the verdict", status)
	}
	if hdr[refusalsHeader] != "3" {
		t.Fatalf("X-Spore-Refusals = %q, want 3", hdr[refusalsHeader])
	}
	got, ok := hdr[refusalsBasisHeader]
	if !ok {
		t.Fatalf("/list published a count of %q with no %s header. A polling "+
			"client cannot tell a standing total it has already acted on from "+
			"three payloads dropped since its last ask, and those have opposite "+
			"responses", hdr[refusalsHeader], refusalsBasisHeader)
	}
	if got != refusalsBasisLifetime {
		t.Fatalf("%s = %q, want %q", refusalsBasisHeader, got, refusalsBasisLifetime)
	}
}

func TestTheGetSurfaceStatesTheSameBasis(t *testing.T) {
	// /get on a MISS is where a client goes to ask why its contact's mail is
	// absent, so the refusal count on that miss is the answer -- with the same
	// period ambiguity as /list unless the basis travels with it.
	srv := mailboxServingRefusals(t, `{"sender_not_pinned":3}`)
	status, hdr := getHeaders(t, srv, "/get/no-such-id")
	if status != 404 {
		t.Fatalf("status = %d, want 404 -- the fix must not change the verdict", status)
	}
	if hdr[refusalsHeader] != "3" {
		t.Fatalf("/get published no refusal count on a miss: %v", hdr)
	}
	if hdr[refusalsBasisHeader] != refusalsBasisLifetime {
		t.Fatalf("/get stated count %q with basis %q, want %q -- one surface "+
			"cannot describe the same number in two periods", hdr[refusalsHeader],
			hdr[refusalsBasisHeader], refusalsBasisLifetime)
	}
}

func TestTheBasisIsTheDurableLifetimeNotThisResponse(t *testing.T) {
	// THE DISCRIMINATOR. A header that said "this-response" here would be a lie
	// the moment a second read republished the same figure, which the control
	// below measures. Pin the value this build may write, and pin it in a set so
	// a future "per-read" mode cannot be added without a decision.
	allowed := map[string]bool{
		refusalsBasisLifetime: true,
	}
	for _, tc := range []string{`{"sender_not_pinned":1}`, `{"undecryptable":7}`} {
		srv := mailboxServingRefusals(t, tc)
		_, hdr := getHeaders(t, srv, "/list")
		if !allowed[hdr[refusalsBasisHeader]] {
			t.Fatalf("basis = %q over %s, which is not a basis this build may "+
				"state: the counters are never recomputed per read, so any label "+
				"other than the durable lifetime is false", hdr[refusalsBasisHeader], tc)
		}
	}
}

func TestAnUnattributedCountAlsoStatesItsBasis(t *testing.T) {
	// The unattributed total is read off the SAME durable record, so an
	// unattributed-only response would otherwise carry a number with no period.
	srv := mailboxServingRefusals(t, `{"totally_invented_cause":99}`)
	_, hdr := getHeaders(t, srv, "/list")
	if hdr[refusalsUnattributedHeader] != "99" {
		t.Fatalf("X-Spore-Refusals-Unattributed = %q, want 99: %v",
			hdr[refusalsUnattributedHeader], hdr)
	}
	if hdr[refusalsBasisHeader] != refusalsBasisLifetime {
		t.Fatalf("an unattributed count of %q was published with basis %q -- "+
			"the period is missing exactly where the count's meaning is weakest",
			hdr[refusalsUnattributedHeader], hdr[refusalsBasisHeader])
	}
	if _, ok := hdr[refusalsHeader]; ok {
		t.Fatalf("an unattributable count was summed into the known total: %v", hdr)
	}
}

func TestTheAccessorSaysLifetimeNotSinceOpened(t *testing.T) {
	// The accessor's docstring said "since this mailbox was opened", which the
	// restart measurement below falsifies. A docstring is not a surface, but it is
	// what the next editor reads before changing the wire.
	// WORKING TREE, never `HEAD:` -- the docstring fix is uncommitted while this
	// pin is written, so a HEAD: read reports the old sentence and reddens a
	// correct change. Same trap as the control below, caught the same way.
	out, err := os.ReadFile("mailbox.go")
	if err != nil {
		t.Fatalf("cannot read mailbox.go (%v), so this arm cannot run", err)
	}
	src := string(out)
	i := strings.Index(src, "// RefusalCounts reports")
	if i < 0 {
		t.Fatalf("mailbox.go no longer documents RefusalCounts, so this arm is " +
			"reading the wrong file")
	}
	doc := src[i:min(i+1200, len(src))]
	if strings.Contains(doc, "since this\n// mailbox was opened") ||
		strings.Contains(doc, "since this mailbox was opened") {
		t.Fatalf("RefusalCounts still says the count is 'since this mailbox was "+
			"opened'; a restart continues the same series, so that sentence and "+
			"the wire disagree about the period.\n--- doc ---\n%s", doc)
	}
	if !strings.Contains(doc, "LIFETIME") && !strings.Contains(doc, "lifetime") {
		t.Fatalf("RefusalCounts does not name the lifetime basis the wire states, "+
			"so the accessor and %s can drift.\n--- doc ---\n%s", refusalsBasisHeader, doc)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// -------------------------------------------------------------- controls ---

func TestACleanListSendsNoBasisHeader(t *testing.T) {
	// ABSENT IS NOT ZERO holds for the basis too: a mailbox that has never
	// refused sends no count and therefore no period, and a client can tell that
	// from "this server does not report a period".
	srv := mailboxServingRefusals(t, "")
	status, hdr := getHeaders(t, srv, "/list")
	if status != 200 {
		t.Fatalf("status = %d, want 200", status)
	}
	for _, name := range []string{refusalsHeader, refusalsBasisHeader} {
		if v, ok := hdr[name]; ok {
			t.Fatalf("a clean mailbox published %s: %q -- absent must stay absent",
				name, v)
		}
	}
}

func TestTwoReadsRepublishTheSameCount(t *testing.T) {
	// THE MEASUREMENT THAT MAKES THE FIX NECESSARY, pinned so a later "make it
	// per-response" edit has to confront it: over an unchanged mailbox, two
	// consecutive reads state the SAME figure. A count that does not move between
	// reads is not a per-response count, and a client reading it as one re-alerts
	// on mail it already handled.
	srv := mailboxServingRefusals(t, `{"sender_not_pinned":3}`)
	_, first := getHeaders(t, srv, "/list")
	_, second := getHeaders(t, srv, "/list")
	if first[refusalsHeader] == "" {
		t.Fatalf("first read stated no count, so this control cannot speak: %v", first)
	}
	if first[refusalsHeader] != second[refusalsHeader] {
		t.Fatalf("count moved between two reads of an UNCHANGED mailbox: %q then "+
			"%q -- if this ever becomes per-response the basis label must change "+
			"with it", first[refusalsHeader], second[refusalsHeader])
	}
	if first[refusalsBasisHeader] != second[refusalsBasisHeader] {
		t.Fatalf("basis changed between two reads of an unchanged mailbox: %q "+
			"then %q", first[refusalsBasisHeader], second[refusalsBasisHeader])
	}
}

func TestControlThePreFixSurfaceStatesNoBasis(t *testing.T) {
	// BY VALUE, on the pre-fix blob: the header this build now writes must be
	// absent there, and the false contract must be present. A control that cannot
	// distinguish the two trees is vacuous.
	out, err := exec.Command("git", "-C", "..", "cat-file", "blob",
		preFixNoBasisSHA).Output()
	if err != nil {
		t.Fatalf("pinned pre-fix blob %s unavailable (%v), so this control cannot "+
			"run -- an instrument that cannot load its own datum reports nothing",
			preFixNoBasisSHA, err)
	}
	pre := string(out)
	if strings.Contains(pre, "Refusals-Basis") {
		t.Fatalf("pre-fix blob %s already carries a basis header, so the guard "+
			"arms are not aimed at this defect", preFixNoBasisSHA)
	}
	if !strings.Contains(pre, "the counts describe this response and not a previous one") {
		t.Fatalf("pre-fix blob %s does not carry the false contract this fix "+
			"removes, so the defect is not where this pin says it is", preFixNoBasisSHA)
	}
	// AND THE LIVE TREE MUST FAIL THE SAME PREDICATE. Read from the WORKING
	// TREE, never `HEAD:` -- the fix is uncommitted while this pin is written,
	// so a HEAD: read would have this control report the defect still present
	// and pass only after the commit. My first version did exactly that and
	// went red on correct code.
	live, err := os.ReadFile("refusal_surface.go")
	if err != nil {
		t.Fatalf("cannot read refusal_surface.go (%v)", err)
	}
	if strings.Contains(string(live), "the counts describe this response and not a previous one") {
		t.Fatalf("the live tree still states the per-response contract, so the " +
			"predicate cannot distinguish the two trees")
	}
	if !strings.Contains(string(live), "Refusals-Basis") {
		t.Fatalf("the live tree does not declare the basis header, so the guard " +
			"arms would be vacuous")
	}
}

func TestControlTheBasisSymbolsLiveOutsideEveryOverlay(t *testing.T) {
	// This package's negative controls compile the WHOLE package against an
	// OVERLAY that reverts http.go, log.go and mailbox.go to pinned pre-fix
	// blobs. A symbol declared in one of those files is absent from the tree a
	// control builds, so the control dies of `undefined: refusalsBasisHeader` --
	// a build error that measures nothing. The new constants must live in
	// refusal_surface.go, which no overlay reverts.
	overlaid := []string{"http.go", "log.go", "mailbox.go"}
	read := 0
	for _, name := range []string{"refusalsBasisHeader", "refusalsBasisLifetime"} {
		for _, f := range overlaid {
			body, err := os.ReadFile(f)
			if err != nil {
				t.Fatalf("cannot read the overlaid file %s (%v) -- an instrument "+
					"that cannot load its own datum reports nothing", f, err)
			}
			read++
			if strings.Contains(string(body), name) {
				t.Fatalf("%s is declared in the OVERLAID file %s -- every overlay "+
					"control would then fail to compile, and a control that dies of "+
					"a build error has measured nothing", name, f)
			}
		}
	}
	if read != 6 {
		t.Fatalf("read %d of 6 overlaid files, so this arm cannot speak", read)
	}
	// And the file that DOES declare them must be the one no overlay reverts.
	own, err := os.ReadFile("refusal_surface.go")
	if err != nil {
		t.Fatalf("cannot read refusal_surface.go (%v)", err)
	}
	for _, name := range []string{"refusalsBasisHeader", "refusalsBasisLifetime"} {
		if !strings.Contains(string(own), name) {
			t.Fatalf("%s is not declared in refusal_surface.go, so this control is "+
				"checking the wrong location", name)
		}
	}
}
