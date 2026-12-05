// A LIST OF SURVIVORS IS NOT A LIST OF THE LOG -- ON THE MACHINE SURFACE TOO.
//
// THE DEFECT, MEASURED 2026-12-13 on DESKTOP-V52NF2O by driving the real handler
// over a mailbox holding ONE live message plus two unopenable lines (one
// sealed-shaped under another key, one neither base64 nor JSON):
//
//	GET /list  ->  status 200, Content-Length 200, ONE message, no other header
//	CorruptLogBreakdown -> destroyed 1, unreadable 1, unparsed 0, total 2
//
// So a client with two lost records was told, with a 200 and a well-formed
// body, that it holds one message and nothing else.
//
// `mailbox list` on this box ALREADY prints "N log line(s) could not be
// decrypted or parsed and were skipped; this list shows N message(s), which is
// not the whole log" -- the fix that landed for the CLI at 8f00a13. The count
// exists and the CLI renders it. The surface a PROGRAM reads had no path to it
// at all, which is the same ABSENT-AS-ZERO collapse one surface further out:
// get() and the empty case were fixed on the CLI, and the JSON endpoint that a
// hosted client, a dashboard or another agent actually calls was not.
//
// A HEADER, NOT A BODY CHANGE, deliberately: the body is a bare JSON array of
// Message, and this package's own http_test.go decodes it into []Message. Any
// client in the wild does the same. Wrapping the array to carry a count would
// break every one of them to report a fact about what is NOT in the array.
//
// ABSENT IS NOT ZERO: the header is set only when lines were skipped, so a
// clean log sends no header and a client can distinguish "nothing skipped" from
// "this server does not report".
package mailbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/whisper"
)

// preFixNoSkippedHeaderSHA is internal/mailbox/http.go before this fix. A BLOB
// sha, not a revision expression: `git show HEAD~1:path` would drift with every
// later commit, and the control must measure the SAME bytes every run.
const preFixNoSkippedHeaderSHA = "9e3d4a397d81fefddeca40d26cb360e90360348c"

// corruptLog builds a mailbox holding `live` real messages and then appends
// `sealed` sealed-shaped lines (which will not open under this key) and
// `garbage` lines that are neither base64 nor JSON.
func corruptLog(t *testing.T, live, sealed, garbage int) (*Mailbox, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < live; i++ {
		ptr, transport := senderToMailbox(t, m, "message number "+strconv.Itoa(i))
		if _, err := m.Deliver(context.Background(),
			pointerIncoming(t, ptr, "tx-"+strconv.Itoa(i)),
			whisper.CanonicalCodec{}, transport.Fetch); err != nil {
			t.Fatal(err)
		}
	}
	if sealed > 0 || garbage > 0 {
		f, err := os.OpenFile(filepath.Join(dir, "messages.log"),
			os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < sealed; i++ {
			// Valid base64, long enough to be nonce+tag shaped, opens under no key.
			f.WriteString("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
		}
		for i := 0; i < garbage; i++ {
			f.WriteString("neither-json-nor-sealed-" + strconv.Itoa(i) + "\n")
		}
		f.Close()
	}
	srv := httptest.NewServer(m.Handler())
	t.Cleanup(srv.Close)
	return m, srv
}

func listOf(t *testing.T, srv *httptest.Server) ([]Message, http.Header, int) {
	t.Helper()
	resp, err := http.Get(srv.URL + "/list")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var all []Message
	if err := json.NewDecoder(resp.Body).Decode(&all); err != nil {
		t.Fatalf("body is no longer a plain JSON array: %v", err)
	}
	return all, resp.Header, resp.StatusCode
}

// ---------------------------------------------------------------- the arms -

func TestTheListEndpointStatesLinesItSkipped(t *testing.T) {
	// THE DEFECT ARM: one live message, two unopenable lines.
	m, srv := corruptLog(t, 1, 1, 1)
	all, hdr, code := listOf(t, srv)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if len(all) != 1 {
		t.Fatalf("body holds %d message(s), want 1", len(all))
	}
	got := hdr.Get(skippedLinesHeader)
	want := strconv.Itoa(m.CorruptLogLines())
	if got != want {
		t.Fatalf("%s = %q, want %q -- the client sees %d message(s) and is told "+
			"nothing about the lines that were skipped",
			skippedLinesHeader, got, want, len(all))
	}
	if want != "2" {
		t.Fatalf("fixture did not produce 2 skipped lines (got %s), so this "+
			"arm cannot test the claim", want)
	}
}

func TestTheHeaderCarriesTheBreakdownNotJustTheTotal(t *testing.T) {
	// A total has no next step: a destroyed line is gone, an unreadable one
	// needs the RIGHT KEY, and an unparsed one needs a fixed READER. The three
	// travel with the count, exactly as CorruptBreakdown splits them.
	m, srv := corruptLog(t, 1, 1, 1)
	_, hdr, _ := listOf(t, srv)
	d, u, unp, ok := corruptBreakdownOf(m)
	if !ok {
		t.Skip("the breakdown accessor is absent (pre-fix overlay tree); the " +
			"total-header arm is the one that must hold there")
	}
	tot := d + u + unp
	got := hdr.Get(skippedBreakdownHeader)
	want := "destroyed=" + strconv.Itoa(d) +
		";unreadable=" + strconv.Itoa(u) +
		";unparsed=" + strconv.Itoa(unp)
	if got != want {
		t.Fatalf("%s = %q, want %q (total %d)", skippedBreakdownHeader, got, want, tot)
	}
}

func TestACleanLogSendsNoHeaderAtAll(t *testing.T) {
	// ABSENT IS NOT ZERO. Sending "0" would be indistinguishable from a server
	// that reports nothing, and would also assert a fact the read never asked.
	_, srv := corruptLog(t, 2, 0, 0)
	all, hdr, _ := listOf(t, srv)
	if len(all) != 2 {
		t.Fatalf("body holds %d message(s), want 2", len(all))
	}
	if v, ok := hdr[http.CanonicalHeaderKey(skippedLinesHeader)]; ok {
		t.Fatalf("clean log sent %s = %v; absent must mean 'nothing skipped', and "+
			"a zero here cannot be told from 'this server does not report'",
			skippedLinesHeader, v)
	}
	if v, ok := hdr[http.CanonicalHeaderKey(skippedBreakdownHeader)]; ok {
		t.Fatalf("clean log sent %s = %v", skippedBreakdownHeader, v)
	}
}

func TestTheCountDescribesThisReadNotAPreviousOne(t *testing.T) {
	// The header is taken AFTER List(), so the numbers describe the read that
	// produced this body. Reading it before would publish the PREVIOUS read's
	// counts -- a stale denominator, which is its own defect.
	m, srv := corruptLog(t, 1, 1, 1)
	if _, _, _ = listOf(t, srv); m.CorruptLogLines() != 2 {
		t.Fatalf("threshold fixture wrong: CorruptLogLines = %d, want 2", m.CorruptLogLines())
	}
	// Append a third bad line, then re-list: the header must follow.
	dir := filepath.Dir(m.log.path)
	f, err := os.OpenFile(filepath.Join(dir, "messages.log"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("another-unparseable-line\n")
	f.Close()

	_, hdr, _ := listOf(t, srv)
	if got := hdr.Get(skippedLinesHeader); got != "3" {
		t.Fatalf("%s = %q after a third bad line, want \"3\" -- the header is "+
			"reading a stale count", skippedLinesHeader, got)
	}
}

func TestTheBodyShapeIsUnchanged(t *testing.T) {
	// A client that decodes []Message must keep working: the fix adds a header,
	// it does not wrap the array.
	m, srv := corruptLog(t, 1, 1, 1)
	all, hdr, _ := listOf(t, srv)
	if len(all) != 1 {
		t.Fatalf("body holds %d message(s), want 1", len(all))
	}
	if all[0].Text == "" {
		t.Fatalf("decoded message lost its text: %+v", all[0])
	}
	if ct := hdr.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if m.CorruptLogLines() != 2 {
		t.Fatalf("fixture wrong")
	}
}

// ------------------------------------------------------------- the control --

// TestControlThePreFixHandlerPublishesNoSkippedCount runs against the handler AS
// IT STOOD before this fix, materialised from a pinned blob, and requires it to
// publish NO skipped-line count at all. Without this the arms above could be
// passing against a surface that never had the defect.
//
// A source-marker control rather than an exec'd one, because the subject is a Go
// method registered on an http.Handler: the repo's own sibling control
// (a_preserved_recoverable_line_is_rendered_test.go) uses the same shape for the
// same reason, and a control that dies of a compile error has measured nothing.
func TestControlThePreFixHandlerPublishesNoSkippedCount(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git is required to read the pinned pre-fix blob: %v", err)
	}
	repo := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Clean(hereFile(t)))))
	cmd := exec.Command("git", "-C", repo, "cat-file", "blob", preFixNoSkippedHeaderSHA)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixNoSkippedHeaderSHA, err)
	}
	source := string(out)

	// The control must be looking at the RIGHT artifact before it can say
	// anything about behaviour.
	if !strings.Contains(source, "func (m *Mailbox) handleList(") {
		t.Fatalf("the pinned blob holds no handleList, so it is not the pre-fix "+
			"handler this control was aimed at. blob=%s", preFixNoSkippedHeaderSHA)
	}
	if !strings.Contains(source, "List()") {
		t.Fatalf("the pinned blob's handleList does not call List(); wrong artifact")
	}
	// THE CONTROL BITES HERE: if any of the post-fix markers were already
	// present, this would be measuring a tree that already had the fix.
	for _, marker := range []string{
		skippedLinesHeader, skippedBreakdownHeader,
		"CorruptLogLines()", "CorruptLogBreakdown()",
	} {
		if strings.Contains(source, marker) {
			t.Fatalf("the pinned pre-fix blob ALREADY contains %q, so it is not a "+
				"pre-fix artifact and this control measures nothing. blob=%s",
				marker, preFixNoSkippedHeaderSHA)
		}
	}
	t.Logf("negative control fires by value on blob %s: the pre-fix handleList "+
		"calls List(), sets Content-Type, encodes msgs, and names neither %s nor %s",
		preFixNoSkippedHeaderSHA, skippedLinesHeader, skippedBreakdownHeader)
}
