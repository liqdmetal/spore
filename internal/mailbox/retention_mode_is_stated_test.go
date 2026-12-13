// THE COUNT A PROGRAM READS DID NOT SAY WHETHER ROTATION WOULD ACT ON IT.
//
// THE DEFECT, MEASURED 2026-12-13 through the real Handler() over a log holding
// one delivered message and one undated legacy line, at each policy the daemon
// can run under:
//
//	-log-ttl 0        X-Spore-Undated-Messages: 1   Trim: undated_dropped=0
//	                                                      ageRotOff=true kept=2
//	-log-ttl default  X-Spore-Undated-Messages: 1   Trim: undated_dropped=1
//	                                                      ageRotOff=false kept=1
//
// retention_fate.go documents undatedMessagesHeader as counting records "on
// their way OUT" and "scheduled for destruction". That is true only while
// age-based rot is on, and `-log-ttl 0` is a documented opt-out that keeps every
// record. The header was written from undatedIn(msgs) alone, which sees the
// records and cannot see the policy.
//
// So at the opt-out the daemon told a program "1 record is scheduled for
// destruction" and then retained both. A client that prunes its own copy on
// that signal deletes mail the mailbox still holds -- the ABSENT-vs-ZERO
// collapse in the destructive direction: a fact about the RECORDS published as a
// fact about their FATE.
//
// WHY THE CLI DID NOT HAVE THIS. `mailbox list` opens its own Mailbox and cannot
// see another process's -log-ttl, which is why undatedRetentionNote states BOTH
// outcomes instead of naming one (cmd/spore/mailboxcmd.go:1264). The HTTP
// daemon is the opposite case: it owns the mailbox, so m.logTTL there is the
// policy in force. The surface that could know was the one that said nothing.
//
// WHAT IS NOT CHANGED. The count is correct under every policy -- those records
// really have no provable age -- so it is neither zeroed nor withheld. A SECOND
// header states the mode the count is read under, and names no TTL because the
// only honest answer is on/off.
//
// THE TWO-ARGUMENT stateUndatedRetention IS KEPT ON PURPOSE. This package's
// negative controls compile the WHOLE package against an OVERLAY that reverts
// http.go to a pinned pre-fix blob, and those blobs call
// stateUndatedRetention(w, msgs). Removing that signature would make every one
// of them die of "too many arguments" -- a build error that measures nothing,
// the exact failure retention_fate.go's own header comment records five times.
package mailbox

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// preFixFateBlob is internal/mailbox/retention_fate.go BEFORE this fix. A BLOB
// sha, never a revision expression: `git show HEAD:path` becomes the fix it
// controls the moment this commits.
const preFixFateBlob = "1bf4802220c0d19d5c4f81e9f33db62fbe5cb291"

// retentionModePreFixHTTPBlob is internal/mailbox/http.go before this fix -- the handler that
// called stateUndatedRetention without a policy.
const retentionModePreFixHTTPBlob = "988d8222f05e99ef2d1fb4458fe22144e45deb3c"

// THE BEHAVIOURAL ARM. The assertion is not "the header says off". It is that
// the header and Trim AGREE about whether this record will be destroyed, so a
// future change that keeps the header but breaks the trim -- or the reverse --
// reddens here too.
func TestADisabledRetentionDoesNotReportARecordAsDoomed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ttl    time.Duration
		wantOn string
	}{
		{"default retention", DefaultLogTTL, "on"},
		{"retention disabled", 0, "off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, srv, _ := logWithUndated(t, 1, 1)
			defer srv.Close()
			m.SetLogTTL(tc.ttl)

			resp, err := srv.Client().Get(srv.URL + "/list")
			if err != nil {
				t.Fatalf("GET /list: %v", err)
			}
			resp.Body.Close()

			if got := resp.Header.Get(undatedMessagesHeader); got != "1" {
				t.Fatalf("%s = %q, want \"1\" -- the count is true under every "+
					"policy, so withholding or zeroing it would be a second lie",
					undatedMessagesHeader, got)
			}
			if got := resp.Header.Get(undatedRetentionHeader); got != tc.wantOn {
				t.Fatalf("%s = %q with -log-ttl %v, want %q",
					undatedRetentionHeader, got, tc.ttl, tc.wantOn)
			}

			// THE RECONCILIATION: what Trim then actually does.
			rep, err := m.TrimLog(time.Now())
			if err != nil {
				t.Fatalf("TrimLog: %v", err)
			}
			// THE RECONCILIATION, read off Trim's own counters and NOT off
			// AgeRotOff. This package's overlay controls revert log.go to a blob
			// that predates that field, and they compile the WHOLE package -- so
			// a reference to it here turns eight unrelated controls into build
			// errors that measure nothing. MEASURED 2026-12-13: exactly that,
			// eight reds, before this line stopped naming the field. Undated and
			// Kept are old enough to exist in every overlaid blob.
			dropped := rep.Undated > 0
			claimed := resp.Header.Get(undatedRetentionHeader) == "on"
			if dropped != claimed {
				t.Fatalf("the header claims rotation is %q but Trim dropped %d "+
					"undated record(s) and kept %d -- the surface and the "+
					"retention path disagree, which is the defect this header "+
					"exists to remove",
					resp.Header.Get(undatedRetentionHeader), rep.Undated, rep.Kept)
			}
		})
	}
}

// THE LOOKUP ARM. /get is the surface a client polls when it believes a record
// should exist, so it must carry the same mode statement /list does.
func TestAGetStatesTheRetentionModeToo(t *testing.T) {
	// One dated record seeds messages.log: logWithUndated opens the file for
	// append to add the undated lines, and a mailbox with no dated delivery has
	// no file yet. The header still describes only the undated record.
	m, srv, _ := logWithUndated(t, 1, 1)
	defer srv.Close()
	m.SetLogTTL(0)
	ids := undatedTxIDs(t, m)
	if len(ids) != 1 {
		t.Fatalf("fixture yields %d undated id(s), want 1: %v", len(ids), ids)
	}
	hdr, code := getOf(t, srv, ids[0])
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if got := hdr.Get(undatedRetentionHeader); got != "off" {
		t.Fatalf("%s = %q beside a 200 with retention disabled, want \"off\" -- "+
			"a client polling only /get would otherwise still be told its record "+
			"is doomed", undatedRetentionHeader, got)
	}
}

// COUNTER-ARM. A mailbox with nothing undated must send NEITHER header, so the
// mode cannot become "the daemon is up" noise on every response.
func TestACleanMailboxSendsNoRetentionMode(t *testing.T) {
	m, srv, txids := logWithUndated(t, 2, 0)
	defer srv.Close()
	m.SetLogTTL(0)
	if len(txids) != 2 {
		t.Fatalf("fixture yields %d dated id(s), want 2", len(txids))
	}
	resp, err := srv.Client().Get(srv.URL + "/list")
	if err != nil {
		t.Fatalf("GET /list: %v", err)
	}
	resp.Body.Close()
	if got := resp.Header.Get(undatedMessagesHeader); got != "" {
		t.Fatalf("%s = %q over a log with no undated record", undatedMessagesHeader, got)
	}
	if got := resp.Header.Get(undatedRetentionHeader); got != "" {
		t.Fatalf("%s = %q over a log with no undated record, want ABSENT",
			undatedRetentionHeader, got)
	}
}

// SEPARATION. The mode must not be a restatement of the count: a mailbox with
// THREE undated records says "3" and one mode, not a number scaled by anything.
func TestTheModeIsNotAScaledCount(t *testing.T) {
	m, srv, _ := logWithUndated(t, 1, 3)
	defer srv.Close()
	m.SetLogTTL(0)
	resp, err := srv.Client().Get(srv.URL + "/list")
	if err != nil {
		t.Fatalf("GET /list: %v", err)
	}
	resp.Body.Close()
	if got := resp.Header.Get(undatedMessagesHeader); got != "3" {
		t.Fatalf("%s = %q, want \"3\"", undatedMessagesHeader, got)
	}
	if got := resp.Header.Get(undatedRetentionHeader); got != "off" {
		t.Fatalf("%s = %q, want \"off\" -- the mode is a policy, not a count",
			undatedRetentionHeader, got)
	}
}

// BY-VALUE CONTROL 1: the pinned pre-fix source had no mode header at all, so
// the defect was its ABSENCE and every arm above is testing the right thing.
func TestControlThePreFixSourceHadNoRetentionMode(t *testing.T) {
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", preFixFateBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixFateBlob, err)
	}
	src := string(out)
	if strings.Contains(src, "undatedRetentionHeader") ||
		strings.Contains(src, "X-Spore-Undated-Retention") {
		t.Fatalf("blob %s already states a retention mode, so it postdates this "+
			"fix and is the wrong control", preFixFateBlob[:12])
	}
	if !strings.Contains(src, "undatedMessagesHeader") {
		t.Fatalf("blob %s does not carry the count header either, so it is not "+
			"the file this controls", preFixFateBlob[:12])
	}
}

// BY-VALUE CONTROL 2: the shipped pre-fix handler could not answer the question
// at all. Read off the bytes that produced the defect, not described in prose:
// the call site passes the records and nothing else, so no amount of reading
// could recover the policy.
func TestControlThePreFixHandlerStatedACountAndNoPolicy(t *testing.T) {
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", retentionModePreFixHTTPBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", retentionModePreFixHTTPBlob, err)
	}
	src := string(out)
	if !strings.Contains(src, "stateUndatedRetention(w, msgs)") {
		t.Fatalf("blob %s carries no two-argument call, so it is not the handler "+
			"this fix replaces", retentionModePreFixHTTPBlob[:12])
	}
	if strings.Contains(src, "stateUndatedRetentionAt") {
		t.Fatalf("blob %s already calls the policy-aware form, contradicting the "+
			"measured defect", retentionModePreFixHTTPBlob[:12])
	}
	if strings.Contains(src, "logTTL") {
		t.Fatalf("blob %s already referenced the policy, which would mean the "+
			"handler could have stated the mode and did not", retentionModePreFixHTTPBlob[:12])
	}
}

// THE CONSTRAINT, PINNED. Overlay controls compile the whole package against
// pinned http.go blobs whose handleList/handleGet call
// stateUndatedRetention(w, msgs). The supervisor that trims that function must
// redden HERE first, rather than turning five controls into build errors that
// report nothing about the defect they exist to catch.
func TestTheTwoArgumentFormSurvivesForTheOverlayControls(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(wd, "retention_fate.go"))
	if err != nil {
		t.Fatalf("read retention_fate.go: %v", err)
	}
	src := string(raw)
	if !strings.Contains(src, "func stateUndatedRetention(w http.ResponseWriter, msgs []Message)") {
		t.Fatalf("the two-argument stateUndatedRetention is gone; every overlay "+
			"control that reverts http.go to a pre-fix blob will now fail to "+
			"COMPILE (%s)", "too many arguments")
	}
}
