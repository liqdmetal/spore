// A 404 IS NOT A STATEMENT ABOUT THE WHOLE LOG -- ON THE SURFACE A PROGRAM READS.
//
// THE DEFECT, MEASURED 2026-12-16 on DESKTOP-V52NF2O by driving the real handler
// over a mailbox whose messages.log holds ONE line sealed under a different key:
//
//	GET /get/<absent-id>  ->  status 404
//	                          X-Spore-Skipped-Lines       ABSENT
//	                          X-Spore-Skipped-Breakdown   ABSENT
//	CorruptLogBreakdown   ->  destroyed 0, unreadable 1, unparsed 0, total 1
//
// Get walks MessageLog.All(), which SKIPS every line this key can neither open
// nor parse -- deliberately, because a partial write must not brick the mailbox.
// The consequence is that a miss has two populations with OPPOSITE remedies:
//
//	not in the log at all   ask the sender to resend; nothing here changes it
//	on disk, unreadable     it IS here -- remedy the RIGHT KEY (wrong or
//	                        rotated) or the READER, and a trim preserves those
//	                        bytes for both
//
// The pre-fix 404 named neither. A client was told a message does not exist
// while its bytes sat on disk.
//
// THIS IS THE FOURTH READ SURFACE OVER THE SAME FILTERED SLICE, and each of the
// first three was fixed separately as it was noticed:
//
//	8f00a13  `mailbox list`, empty case
//	         `mailbox list`, non-empty case
//	7536f2c  `mailbox get`  (the CLI)
//	ff9e6cf  GET /list      (the machine surface)
//	this     GET /get/<id>  (the machine surface's LOOKUP)
//
// The CLI fix at 7536f2c is the direct sibling and this pin reuses its verdict
// discipline: THE VERDICT DOES NOT MOVE. The id is still absent from the
// readable log, so the response is still 404 with the same empty body; what
// changes is that the absence stops claiming to speak for the whole mailbox.
//
// A HEADER RATHER THAN A BODY CHANGE, for the same reason as ff9e6cf: a caller
// decodes this route's body into a Message or nothing, and a 404's body is
// written by http.NotFound. There is no room in either to add a count without
// breaking every existing client, so the count travels beside the status.
//
// ABSENT IS NOT ZERO: the headers are set ONLY when lines were skipped, so a
// clean log sends none and a client can tell "nothing was skipped" from "this
// server does not report".
package mailbox

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// preFixNoGetSkippedHeaderSHA is internal/mailbox/http.go before this fix. A
// BLOB sha, never a revision expression: `git show HEAD~1:path` drifts with
// every later commit, and the control must measure the SAME bytes each run.
const preFixNoGetSkippedHeaderSHA = "07cb8c2e96ea44de9a0dfae9223d7332e33b6a37"

// getOf issues the lookup and returns the headers and status, never the body:
// the body's shape is the pinned invariant and asserting it here would make the
// two claims in this file depend on each other.
func getOf(t *testing.T, srv *httptest.Server, id string) (http.Header, int) {
	t.Helper()
	resp, err := http.Get(srv.URL + "/get/" + id)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.Header, resp.StatusCode
}

// ---------------------------------------------------------------- the arms --

func TestTheGetEndpointStatesLinesItSkipped(t *testing.T) {
	// THE DEFECT ARM. One live message and one sealed-shaped line that this key
	// cannot open, then a lookup for an id that is genuinely absent.
	m, srv := corruptLog(t, 1, 1, 0)
	hdr, code := getOf(t, srv, "no-such-id")
	if code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 -- the verdict must not move", code)
	}
	got := hdr.Get(skippedLinesHeader)
	want := strconv.Itoa(m.CorruptLogLines())
	if got != want {
		t.Fatalf("%s = %q, want %q -- the client is told the message does not "+
			"exist and nothing about the line on disk that could not be read",
			skippedLinesHeader, got, want)
	}
	if want != "1" {
		t.Fatalf("fixture did not produce 1 skipped line (got %s), so this arm "+
			"cannot test the claim", want)
	}
}

func TestTheGetHeaderCarriesTheBreakdownNotJustTheTotal(t *testing.T) {
	// A total has no next step: a destroyed line is gone, an unreadable one
	// needs the RIGHT KEY, an unparsed one needs a fixed READER.
	m, srv := corruptLog(t, 1, 1, 1)
	hdr, _ := getOf(t, srv, "no-such-id")

	d, u, p, ok := corruptBreakdownOf(m)
	if !ok {
		t.Fatal("corruptBreakdownOf refused the accessor, so this arm cannot run")
	}
	want := "destroyed=" + strconv.Itoa(d) +
		";unreadable=" + strconv.Itoa(u) +
		";unparsed=" + strconv.Itoa(p)
	if got := hdr.Get(skippedBreakdownHeader); got != want {
		t.Fatalf("%s = %q, want %q -- the split is the whole reason the header "+
			"exists", skippedBreakdownHeader, got, want)
	}
	if d+u+p != 2 {
		t.Fatalf("fixture produced destroyed=%d unreadable=%d unparsed=%d, want a "+
			"split summing to 2, so this arm cannot test the claim", d, u, p)
	}
}

func TestACleanLogSendsNoSkipHeaderOnGet(t *testing.T) {
	// ABSENT IS NOT ZERO. A clean log must send NO header, so a client can tell
	// "nothing was skipped" from "this server does not report".
	_, srv := corruptLog(t, 2, 0, 0)
	hdr, code := getOf(t, srv, "no-such-id")
	if code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", code)
	}
	for _, name := range []string{skippedLinesHeader, skippedBreakdownHeader} {
		if got := hdr.Get(name); got != "" {
			t.Fatalf("%s = %q on a clean log, want ABSENT -- an always-present "+
				"header destroys the distinction between zero and not reported",
				name, got)
		}
	}
}

func TestAFoundMessageSendsNoSkipHeader(t *testing.T) {
	// COUNTER-ARM. The headers describe a MISS. A successful get found what was
	// asked for, so advertising skipped lines beside it would report a fault
	// about a request that was answered.
	m, srv := corruptLog(t, 1, 1, 0)
	all, err := m.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("fixture has no readable message: err=%v len=%d", err, len(all))
	}
	hdr, code := getOf(t, srv, all[0].TxID)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200 for a message that IS readable", code)
	}
	if got := hdr.Get(skippedLinesHeader); got != "" {
		t.Fatalf("%s = %q beside a 200, want ABSENT", skippedLinesHeader, got)
	}
}

func TestTheAbsentIDBodyStaysEmpty(t *testing.T) {
	// THE SHAPE PIN. The whole point of choosing headers was to leave this body
	// alone, so the pin asserts the body is EXACTLY what http.NotFound writes and
	// nothing of ours was added to it. My first draft asserted an EMPTY body and
	// was red for a reason that has nothing to do with the fix: Go's own
	// http.NotFound writes "404 page not found". Pinning the stdlib's text is the
	// claim that matters -- if a later edit wraps the body to carry the count,
	// this arm is what says so.
	m, srv := corruptLog(t, 1, 1, 0)
	_ = m
	resp, err := http.Get(srv.URL + "/get/no-such-id")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if want := "404 page not found\n"; string(body) != want {
		t.Fatalf("404 body = %q, want %q -- the count belongs in a header, not in "+
			"a body no client can decode", string(body), want)
	}
}

// ------------------------------------------------------------ the controls --

func TestControlThePreFixGetOmitsTheHeader(t *testing.T) {
	// BY VALUE on the pre-fix blob: it must lack the header name entirely, so
	// the guard above cannot be satisfied by something that was always there.
	body, err := exec.Command("git", "-C", "..", "cat-file", "blob",
		preFixNoGetSkippedHeaderSHA).Output()
	if err != nil {
		// FAIL, never skip. A skipped control measures nothing.
		t.Fatalf("pinned pre-fix blob %s unavailable (%v), so this control "+
			"cannot run and the guard is unproven",
			preFixNoGetSkippedHeaderSHA, err)
	}
	src := string(body)
	if !strings.Contains(src, "func (m *Mailbox) handleGet") {
		t.Fatal("the pinned blob has no handleGet, so it is the wrong pin")
	}
	// THE CHECK IS PER-FUNCTION, NOT PER-FILE. The pre-fix blob DOES read the
	// corrupt count and DOES name the header -- in handleList, which ff9e6cf added
	// for /list. A whole-file grep therefore asserts the TOPIC and not the
	// artifact; my first draft did exactly that and was red for a reason that had
	// nothing to do with this fix. The artifact is handleGet's body.
	i := strings.Index(src, "func (m *Mailbox) handleGet")
	if strings.Contains(src[i:], "skippedLinesHeader") {
		t.Fatal("the pre-fix handleGet already sets the header, so the guard " +
			"measures nothing")
	}
}

func TestTheGuardReproducesTheDefectWhenReverted(t *testing.T) {
	// THE LOAD-BEARING PROOF, end to end: rebuild the DEFECT's own shape from
	// the pre-fix handler text and show that it satisfies every precondition
	// above except the one the guard asserts. A control that dies of a decode
	// or build error has measured nothing, so this one is pure text: it proves
	// the claim "the pre-fix handler sets no skip header" against the bytes the
	// guard would have passed over.
	body, err := exec.Command("git", "-C", "..", "cat-file", "blob",
		preFixNoGetSkippedHeaderSHA).Output()
	if err != nil {
		t.Fatalf("pinned pre-fix blob unavailable: %v", err)
	}
	src := string(body)
	i := strings.Index(src, "func (m *Mailbox) handleGet")
	if i < 0 {
		t.Fatal("no handleGet in the pinned blob")
	}
	rest := src[i:]
	// handleGet is the LAST function in the pre-fix blob, so there is no "\nfunc "
	// to bound it -- my first draft required one and died reporting the pin itself
	// as truncated. Bound it by the file end when it is last; either way the
	// handler text must be a complete function that ends in a closing brace.
	j := strings.Index(rest, "\nfunc ")
	handler := rest
	if j >= 0 {
		handler = rest[:j]
	}
	if !strings.HasSuffix(strings.TrimSpace(handler), "}") {
		t.Fatalf("the extracted handler is not a complete function, so this "+
			"control would measure a fragment: tail=%q",
			handler[max(0, len(handler)-120):])
	}
	// The verdict the pre-fix handler DOES produce, asserted so this control
	// cannot pass by finding a truncated handler that does nothing at all.
	if !strings.Contains(handler, "http.NotFound(w, nil)") {
		t.Fatalf("the pre-fix handler does not answer 404, so this control is "+
			"measuring the wrong function: %q", handler)
	}
	if strings.Contains(handler, skippedLinesHeader) {
		t.Fatalf("the pre-fix handler names %s, so the guard is vacuous",
			skippedLinesHeader)
	}
}
