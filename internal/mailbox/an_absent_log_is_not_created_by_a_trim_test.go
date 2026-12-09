package mailbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A TRIM ON AN ABSENT LOG CREATED ONE.
//
// MEASURED 2026-12-23 on DESKTOP-V52NF2O at blob 3114315d, driving the real
// Mailbox over a fresh t.TempDir():
//
//	after Open    messages.log absent
//	TrimLog       err=<nil>  kept 0, rotted 0, undated 0, corrupt 0,
//	                         dropped 0, unreadable 0, reclaimed 0,
//	                         future 0, reencrypted 0, unparsed 0
//	after Trim    messages.log EXISTS (0 bytes)
//
// `Mailbox.Open` does not create the log. Trim rewrote "nothing" through a
// temp file and a rename, so an operator's directory went from "this mailbox
// holds no log" to "this mailbox holds an empty log" and every verdict the
// report can render -- Lost(), Repaired(), Preserved() -- was false on the ten
// zero counts, so trimAlertLine returned "" and both daemons logged nothing.
//
// WHY THIS IS THE LANE'S OWN DEFECT CLASS. readAllSplit answers "no file" with
// an empty read, which is right for a READER: there is nothing to read. A trim
// is a REWRITE, and the rewrite could not tell "absent" from "empty" -- the two
// states have the same in-memory description and opposite filesystem effects.
// A pass that examined nothing published the same ten zeros as a pass over an
// empty log, and the difference landed on disk where no report could name it.
//
// WHAT THIS FILE PINS, AND WHAT IT DELIBERATELY DOES NOT. Every arm here reads
// only the FILESYSTEM, so this file compiles against the pinned pre-fix blob and
// the overlay control below can fail by value rather than by a build error. The
// report field (TrimReport.NoLog) is pinned in
// an_absent_log_is_named_in_the_report_test.go, which the control stubs out --
// a control that dies of a missing field measures nothing, which is the same
// trap trim_wrong_key_test.go and the corrupt-count pins already record.

// preFixAbsentLogSHA is a literal BLOB id of internal/mailbox/log.go before
// this fix. Read with `git cat-file blob`; never a revision expression, which
// becomes the fix the moment it commits.
const preFixAbsentLogSHA = "3114315d8c7b001b834dfa8da991019df774ee86"

// absentLogGuardName is the guard the overlay control re-runs by name. It must
// live in THIS file, which the overlay does not touch.
const absentLogGuardName = "TestATrimOnAnAbsentLogDoesNotCreateOne"

// absentLogReportStub is what the overlay substitutes for the report-side pin
// file. The pre-fix blob has no NoLog field, so leaving that file in place
// would make the whole package fail to compile under overlay and the control
// would report a build error instead of the defect.
const absentLogReportStub = "package mailbox\n"

// freshMailboxDir opens a mailbox in a directory holding no log file and
// returns it with the path that must stay absent.
func freshMailboxDir(t *testing.T) (*Mailbox, string) {
	t.Helper()
	dir := t.TempDir()
	mb, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	logPath := filepath.Join(dir, msgsFile)
	if _, statErr := os.Stat(logPath); statErr == nil {
		t.Fatalf("Open created %s, so this fixture cannot measure a trim over "+
			"an absent log", logPath)
	}
	return mb, logPath
}

// TestATrimOnAnAbsentLogDoesNotCreateOne is THE GUARD. It runs on the fixed
// tree, and under overlay on the pinned pre-fix tree where it must fail.
func TestATrimOnAnAbsentLogDoesNotCreateOne(t *testing.T) {
	mb, logPath := freshMailboxDir(t)

	before, err := os.ReadDir(filepath.Dir(logPath))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}

	rep, err := mb.TrimLog(time.Now())
	if err != nil {
		t.Fatalf("TrimLog over an absent log: %v", err)
	}

	// The premise: this really was a pass with nothing in it. If a future
	// fixture carried a message, the file assertion below would be measuring
	// a different case.
	//
	// ONLY Kept IS READ HERE, DELIBERATELY. Three other controls in this
	// package overlay OLDER pre-fix blobs whose TrimReport lacks Dropped,
	// Unparsed and NoLog -- and the whole test package is compiled against
	// each of them. A premise arm reading a field that did not exist then
	// turns those controls into build errors, which measure nothing, and it
	// did exactly that on this file's first run: "rep.Dropped undefined
	// (type TrimReport has no field or method Dropped)" failed
	// TestThePreFixTreeCallsADestroyedPlaintextLineSealed,
	// TestThePreFixTreeRetainsTheFutureRecordByValue and
	// TestLegacyRewriteControlFailsOnThePrefixTree. Kept has been on the
	// struct since before all of them.
	if rep.Kept != 0 {
		t.Fatalf("the fixture is not an empty pass: %q", rep.String())
	}

	if _, statErr := os.Stat(logPath); statErr == nil {
		info, _ := os.Stat(logPath)
		t.Fatalf("a trim over an ABSENT log CREATED %s (%d bytes). "+
			"The pass examined nothing, so it must leave nothing behind: an "+
			"operator's directory now claims to hold a log it never had, and "+
			"every verdict on this report is false, so no daemon logs the "+
			"event. report=%q", logPath, info.Size(), rep.String())
	} else if !os.IsNotExist(statErr) {
		t.Fatalf("stat %s: %v", logPath, statErr)
	}

	after, err := os.ReadDir(filepath.Dir(logPath))
	if err != nil {
		t.Fatalf("readdir after: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("the trim added entries to the mailbox directory: %d -> %d "+
			"(a temp file left behind would look like a log to the next pass)",
			len(before), len(after))
	}
}

// TestAnAbsentLogStillTakesAMessageAfterwards is the control that stops the
// guard being satisfied by a trim that simply refuses to work. The repairs
// must not cost the mailbox its ability to accept mail.
func TestAnAbsentLogStillTakesAMessageAfterwards(t *testing.T) {
	mb, logPath := freshMailboxDir(t)

	if _, err := mb.TrimLog(time.Now()); err != nil {
		t.Fatalf("TrimLog: %v", err)
	}

	if err := mb.log.Add(Message{TxID: "first-after-absent-trim",
		Kind: "text", Text: "arrives", ReceivedAt: time.Now().Unix()}); err != nil {
		t.Fatalf("Add after a trim over an absent log: %v", err)
	}

	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("Add did not create the log: %v", err)
	}
	if info.Size() == 0 {
		t.Fatalf("Add created an EMPTY log, so the message was lost")
	}

	msgs, err := mb.log.All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	if len(msgs) != 1 || msgs[0].TxID != "first-after-absent-trim" {
		t.Fatalf("kept %d message(s) %+v, want the one just added", len(msgs), msgs)
	}
}

// TestATrimOnAnExistingEmptyLogStillRewritesIt is the OTHER control: the two
// states must stop rendering alike IN BOTH DIRECTIONS. A log that exists and
// is empty is a log, and a trim over it is a real pass -- it must not be
// mistaken for an absent one and skipped.
func TestATrimOnAnExistingEmptyLogStillRewritesIt(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, msgsFile)
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatalf("create empty log: %v", err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	l, err := OpenLog(logPath, key)
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}

	if _, err := l.Trim(time.Now(), DefaultLogTTL); err != nil {
		t.Fatalf("Trim over an existing empty log: %v", err)
	}

	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("an existing (empty) log was removed by a trim: %v", err)
	}
}

// TestTheAbsentLogPinIsAimedAtThePreFixArtifact is the by-value control. It
// reads the pinned blob, proves it carries the pre-fix shape (a rewrite with no
// existence check) and not the repair, then re-runs THE GUARD against it under
// `go test -overlay`. A guard that passes there is vacuous.
func TestTheAbsentLogPinIsAimedAtThePreFixArtifact(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}
	out, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixAbsentLogSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixAbsentLogSHA, err)
	}
	source := string(out)

	// Aimed at the right artifact: the pre-fix trim goes straight from the
	// split read to counting, and has no existence probe and no NoLog word.
	if !strings.Contains(source, "all, pres, err := l.readAllSplit()") {
		t.Fatalf("the pinned blob does not carry the pre-fix split read; the "+
			"ontrol is aimed at the wrong file. blob=%s", preFixAbsentLogSHA)
	}
	if strings.Contains(source, "os.IsNotExist(statErr)") {
		t.Fatalf("the pinned blob already carries the existence probe, so it "+
			"cannot be a negative control. blob=%s", preFixAbsentLogSHA)
	}
	if strings.Contains(source, "NoLog") {
		t.Fatalf("the pinned blob already names NoLog; it postdates this fix "+
			"and cannot be the pre-fix tree. blob=%s", preFixAbsentLogSHA)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "log.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix log.go: %v", err)
	}
	reportStub := filepath.Join(work, "absent_log_report_stub.go")
	if err := os.WriteFile(reportStub, []byte(absentLogReportStub), 0o600); err != nil {
		t.Fatalf("write report stub: %v", err)
	}

	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "log.go"): replacement,
			filepath.Join(pkgDir,
				"an_absent_log_is_named_in_the_report_test.go"): reportStub,
		},
	}
	blob, err := json.Marshal(overlay)
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/mailbox/", "-count=1",
		"-run", "^"+absentLogGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard above "+
			"is vacuous. output:\n%s", text)
	}
	// The control must fail on the guard's OWN assertion. A build error or a
	// missing symbol would make it measure nothing.
	if !strings.Contains(text, "a trim over an ABSENT log CREATED") {
		t.Fatalf("the control failed, but not on the guard's own assertion -- "+
			"it measured a build error rather than the defect. output:\n%s", text)
	}
}
