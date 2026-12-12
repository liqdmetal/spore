// THE SURFACE A PROGRAM READS NOW STATES A RETENTION FATE THE CLI ALREADY DID.
//
// THE DEFECT, MEASURED by driving the real handler over a log holding one
// delivered message beside one legacy line with no received_at:
//
//      GET /list -> status 200, X-Spore-Skipped-Lines ABSENT, body holding BOTH
//                   records, the undated one reading as ordinary inbox mail
//
// `mailbox list` and `mailbox get` were both taught that an undated record is
// DROPPED at the next rotation because no age test can cover it
// (undatedRetentionNote, cmd/spore/mailboxcmd.go:1272). The surface a hosted
// client, a dashboard or another agent reads said nothing, so a program was
// handed in a well-formed 200 a record the daemon has already decided to
// destroy -- the same one-defect-two-surfaces shape as the skip headers next
// door (ff9e6cf, 7536f2c), which is why this reuses their rule: a HEADER, not a
// body change, and ABSENT IS NOT ZERO.
//
// THE VERDICT DOES NOT MOVE. Both routes still answer 200 with the same body;
// what changes is that the count of doomed records travels beside it.
package mailbox

import (
        "context"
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

// preFixNoUndatedHeaderSHA is internal/mailbox/http.go before this fix. A BLOB
// sha, never a revision expression: `git show HEAD:path` drifts with every later
// commit, and the control must measure the SAME bytes each run.
const preFixNoUndatedHeaderSHA = "4510845e9a6cd3cc63236ddb4a092c67e93c6629"

// undatedLegacyLine is a record written before received_at existed: the only
// shape whose age cannot be proven, and therefore the only population Trim
// destroys without an age test.
const undatedLegacyLine = `{"kind":"text","txid":"undated-ancient","text":"no timestamp at all"}` + "\n"

// logWithUndated builds a mailbox holding `dated` delivered messages, then
// appends `undated` legacy plaintext lines that carry no received_at, and serves
// it. It returns the dated txids so a lookup arm can ask for a record that is
// NOT doomed. It mirrors corruptLog's construction exactly, which is the shape
// the skip-header pins already prove works against these handlers.
func logWithUndated(t *testing.T, dated, undated int) (*Mailbox, *httptest.Server, []string) {
        t.Helper()
        dir := t.TempDir()
        m, err := Open(dir, nil)
        if err != nil {
                t.Fatal(err)
        }
        var txids []string
        for i := 0; i < dated; i++ {
                txid := "tx-dated-" + strconv.Itoa(i)
                ptr, transport := senderToMailbox(t, m, "message number "+strconv.Itoa(i))
                if _, err := m.Deliver(context.Background(),
                        pointerIncoming(t, ptr, txid),
                        whisper.CanonicalCodec{}, transport.Fetch); err != nil {
                        t.Fatalf("deliver %d: %v", i, err)
                }
                txids = append(txids, txid)
        }
        if undated > 0 {
                f, err := os.OpenFile(filepath.Join(dir, "messages.log"),
                        os.O_APPEND|os.O_WRONLY, 0o600)
                if err != nil {
                        t.Fatal(err)
                }
                for i := 0; i < undated; i++ {
                        if _, err := f.WriteString(undatedLegacyLine); err != nil {
                                f.Close()
                                t.Fatal(err)
                        }
                }
                if err := f.Close(); err != nil {
                        t.Fatal(err)
                }
        }
        srv := httptest.NewServer(m.Handler())
        t.Cleanup(srv.Close)
        return m, srv, txids
}

// undatedTxIDs reports the ids the mailbox returns with no received time, read
// through the same accessor the handler walks so the fixture and the guard agree
// on what "undated" means.
func undatedTxIDs(t *testing.T, m *Mailbox) []string {
        t.Helper()
        all, err := m.List()
        if err != nil {
                t.Fatalf("List: %v", err)
        }
        var ids []string
        for _, msg := range all {
                if msg.ReceivedAt <= 0 {
                        ids = append(ids, msg.TxID)
                }
        }
        return ids
}

// ---------------------------------------------------------------- the arms --

func TestTheListEndpointStatesUndatedRecords(t *testing.T) {
        // THE DEFECT ARM. One delivered message and one legacy line with no
        // received_at: the body holds both, and the header must say one of them
        // is on its way out.
        _, srv, _ := logWithUndated(t, 1, 1)
        all, hdr, code := listOf(t, srv)
        if code != http.StatusOK {
                t.Fatalf("status = %d, want 200 -- the verdict must not move", code)
        }
        // The body invariant: still a bare JSON array holding BOTH records. The
        // whole point of a header was to leave this alone.
        if len(all) != 2 {
                t.Fatalf("body holds %d record(s), want 2 (one dated + one legacy); "+
                        "a header cannot describe a response that lost a record", len(all))
        }
        got := hdr.Get(undatedMessagesHeader)
        if got != "1" {
                t.Fatalf("%s = %q, want \"1\" -- a program reading this array is told "+
                        "nothing about the record the daemon has already decided to drop",
                        undatedMessagesHeader, got)
        }
}

func TestTheListCountIsTheUndatedPopulationNotTheTotal(t *testing.T) {
        // A separation arm: two undated records beside TWO dated ones. If the
        // header were the response length, or a copy of the skipped count, this
        // arm reads "4" and fails.
        _, srv, _ := logWithUndated(t, 2, 2)
        all, hdr, _ := listOf(t, srv)
        if len(all) != 4 {
                t.Fatalf("fixture holds %d record(s), want 4", len(all))
        }
        if got := hdr.Get(undatedMessagesHeader); got != "2" {
                t.Fatalf("%s = %q, want \"2\" -- the count is the UNDATED population, "+
                        "not the response length (%d)", undatedMessagesHeader, got, len(all))
        }
}

func TestACleanListSendsNoUndatedHeader(t *testing.T) {
        // ABSENT IS NOT ZERO. A fully dated log must send NO header, so a client
        // can tell "nothing is doomed" from "this server does not report".
        _, srv, _ := logWithUndated(t, 3, 0)
        all, hdr, _ := listOf(t, srv)
        if len(all) != 3 {
                t.Fatalf("fixture holds %d record(s), want 3", len(all))
        }
        for _, m := range all {
                if m.ReceivedAt <= 0 {
                        t.Fatalf("fixture is not clean: %q has ReceivedAt=%d, so this arm "+
                                "cannot test the zero case", m.TxID, m.ReceivedAt)
                }
        }
        if got := hdr.Get(undatedMessagesHeader); got != "" {
                t.Fatalf("%s = %q on a clean log, want ABSENT -- an always-present header "+
                        "destroys the distinction between zero and not reported",
                        undatedMessagesHeader, got)
        }
}

func TestTheGetEndpointStatesTheDoomedRecordItReturns(t *testing.T) {
        // THE LOOKUP ARM. Asking for the undated record by id still answers 200
        // with that record -- a client asked and the daemon has it -- but the
        // record's fate now travels with the answer.
        m, srv, _ := logWithUndated(t, 1, 1)
        ids := undatedTxIDs(t, m)
        if len(ids) != 1 {
                t.Fatalf("fixture yields %d undated id(s), want 1, so this arm cannot "+
                        "test the claim: %v", len(ids), ids)
        }
        hdr, code := getOf(t, srv, ids[0])
        if code != http.StatusOK {
                t.Fatalf("status = %d, want 200 for a record the mailbox still holds", code)
        }
        if got := hdr.Get(undatedMessagesHeader); got != "1" {
                t.Fatalf("%s = %q beside a 200 for an undated record, want \"1\" -- the "+
                        "caller is handed a record with no word that it will not survive "+
                        "the next rotation", undatedMessagesHeader, got)
        }
}

func TestAGetOfADatedRecordSendsNoUndatedHeader(t *testing.T) {
        // COUNTER-ARM. A dated record's own fate is not in question, so the
        // header must be absent even though the LOG holds a doomed record. This
        // is what stops the header being "the log is dirty" rather than "this
        // response is".
        _, srv, txids := logWithUndated(t, 1, 1)
        if len(txids) != 1 {
                t.Fatalf("fixture yields %d dated id(s), want 1", len(txids))
        }
        hdr, code := getOf(t, srv, txids[0])
        if code != http.StatusOK {
                t.Fatalf("status = %d, want 200", code)
        }
        if got := hdr.Get(undatedMessagesHeader); got != "" {
                t.Fatalf("%s = %q beside a DATED record, want ABSENT -- the count must "+
                        "describe the response, not the whole log",
                        undatedMessagesHeader, got)
        }
}

func TestTheUndatedCountFollowsTheStampNotTheRecord(t *testing.T) {
        // A unit arm on the counting function, so the wiring arms above cannot be
        // satisfied by a helper that returns the slice length. It is also the arm
        // that pins the NEGATIVE stamp: a clock that ran backwards is as
        // unprovable as a missing stamp, and the record is destroyed either way.
        msgs := []Message{
                {TxID: "a", ReceivedAt: 0},
                {TxID: "b", ReceivedAt: 1700000000},
                {TxID: "c", ReceivedAt: -5},
        }
        if got := undatedIn(msgs); got != 2 {
                t.Fatalf("undatedIn = %d over one dated, one zero and one negative stamp, "+
                        "want 2 -- a negative stamp is as unprovable as a zero one", got)
        }
        if got := undatedIn(nil); got != 0 {
                t.Fatalf("undatedIn(nil) = %d, want 0", got)
        }
}

// ------------------------------------------------------------ the controls --

func TestControlThePreFixHandlersOmitTheHeader(t *testing.T) {
        // BY VALUE on the pre-fix blob. FAIL, never skip: a skipped control
        // measures nothing, and this one is the proof the guard is not satisfied
        // by something that was always there.
        body, tarErr := exec.Command("git", "-C", "..", "cat-file", "blob",
                preFixNoUndatedHeaderSHA).Output()
        if tarErr != nil {
                t.Fatalf("pinned pre-fix blob %s unavailable (%v), so this control "+
                        "cannot run and the guard is unproven", preFixNoUndatedHeaderSHA, tarErr)
        }
        src := string(body)
        for _, fn := range []string{"func (m *Mailbox) handleList", "func (m *Mailbox) handleGet"} {
                if !strings.Contains(src, fn) {
                        t.Fatalf("the pinned blob has no %s, so it is the wrong pin", fn)
                }
        }
        if strings.Contains(src, undatedMessagesHeader) {
                t.Fatal("the pre-fix blob already names the header, so the guard measures nothing")
        }
        if strings.Contains(src, "stateUndatedRetention") {
                t.Fatal("the pre-fix blob already calls the helper, so the guard measures nothing")
        }
}

func TestControlTheHeaderIsDeclaredOutsideEveryOverlay(t *testing.T) {
        // THE OVERLAY TRAP, asserted rather than remembered. This package's
        // negative controls compile the WHOLE package against an overlay that
        // reverts http.go to a pinned blob. A symbol declared in http.go would be
        // absent from the tree a control compiles against, and the control would
        // die of `undefined:` -- a build error that measures nothing, which is
        // how five earlier controls reported "the control failed to COMPILE".
        //
        // The declaration sites are read off DISK rather than through `git grep
        // HEAD`, because this file and its sibling may be untracked in the very
        // working tree the guard runs in; a grep over HEAD would then report "no
        // site" and turn a real answer into an instrument failure.
        const marker = "undatedMessagesHeader ="
        dir, err := os.Getwd()
        if err != nil {
                t.Fatal(err)
        }
        entries, err := os.ReadDir(dir)
        if err != nil {
                t.Fatalf("read package dir: %v", err)
        }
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
        // empty result: the constant exists by construction, so zero sites means
        // this arm cannot speak.
        if len(sites) == 0 {
                t.Fatalf("no declaration of %q in any non-test .go file in %s -- either "+
                        "the constant is missing or this instrument cannot see it", marker, dir)
        }
        for _, name := range sites {
                if name == "http.go" || name == "log.go" {
                        t.Fatalf("the header is declared in the OVERLAID file %q -- every "+
                                "overlay control would then fail to compile, and a control "+
                                "that dies of a build error has measured nothing", name)
                }
        }
        if len(sites) != 1 || sites[0] != "retention_fate.go" {
                t.Fatalf("declaration sites = %v, want exactly [retention_fate.go] -- an "+
                        "overlay reverts http.go and log.go to pinned blobs, so the symbol "+
                        "must live where no overlay reaches, and in one file only", sites)
        }
}

func TestControlTheRetentionFileImportsNothingOverlaid(t *testing.T) {
        // THE SECOND HALF OF THE SAME TRAP. A second overlay reverts log.go to a
        // blob that carries neither FutureStamped nor MaxClockSkew, so a call to
        // either from the fate file would break every log.go control too. The
        // fate file must depend only on the record and the standard library.
        raw, err := os.ReadFile(filepath.Join("retention_fate.go"))
        if err != nil {
                t.Fatalf("read retention_fate.go: %v", err)
        }
        src := string(raw)
        for _, forbidden := range []string{"FutureStamped", "MaxClockSkew", "maxClockSkew"} {
                // The NAME may appear in a comment explaining why it is avoided;
                // a CALL may not. Strip comment lines before the check so the
                // doc comment does not redden this arm.
                for _, line := range strings.Split(src, "\n") {
                        trimmed := strings.TrimSpace(line)
                        if strings.HasPrefix(trimmed, "//") {
                                continue
                        }
                        if strings.Contains(trimmed, forbidden) {
                                t.Fatalf("retention_fate.go references %s in code (%q) -- an "+
                                        "overlay reverts log.go to a blob without it, so this "+
                                        "would make every log.go control fail to compile",
                                        forbidden, trimmed)
                        }
                }
        }
}
