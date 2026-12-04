package main

// A RECEIPT STAMPED IN THE FUTURE IS NOT ORDINARY MAIL.
//
// THE DEFECT
// ----------
// MessageLog.Trim already knows the bound. A record stamped further ahead of
// the trim clock than maxClockSkew has an age test that can never fire, so it
// would be retained for ever; Trim re-stamps it to the trim time and counts it
// in TrimReport.Future (internal/mailbox/log.go). That retention decision is
// correct and it was stated NOWHERE the recipient looks.
//
// MEASURED 2026-12-16 at HEAD 46fc7ac (blobs ff951bcb for cmd/spore/mailboxcmd.go,
// 0d588cdf for internal/mailbox/log.go), printing the real receivedStamp for a
// record stamped a century ahead:
//
//	receivedStamp(future) = "2126-11-10 03:04"
//	receivedStamp(now)    = "2026-12-04 03:04"
//
// -- an ordinary date, indistinguishable in shape from a true one. Neither
// `mailbox list` nor `mailbox get` printed a word about it: the list's only
// retention note was undatedRetentionNote, whose predicate is ReceivedAt <= 0,
// so a future stamp fell through both the note and the "unrecorded" rendering.
//
// WHY THAT MATTERS, AND WHAT IS NOT CLAIMED. The recipient's question about a
// date is "when did this arrive", and for this record the displayed answer is
// known to be wrong -- Trim is going to replace it. So the one row whose
// timestamp is untrustworthy read exactly like every trustworthy row, which is
// the ABSENT-vs-ZERO collapse on the timestamp axis one layer above the
// 1970-01-01 defect that receivedStamp was already fixed for.
//
// This is a statement, not a policy change: nothing is refused, hidden or
// retained differently. No TTL is named, for the same reason
// undatedRetentionNote names none -- this process's -log-ttl is a default and a
// daemon may run another value, so any number here would be a confident answer
// to a question this surface cannot see.
//
// GUARDS (FAIL on the pre-fix tree) vs CONTROLS (pass on BOTH)
// ------------------------------------------------------------
//	GUARD   TestTheListStatesThatAFutureStampIsNotTheReceiptTime
//	GUARD   TestTheGetSurfaceStatesTheSameFutureStampFact
//	GUARD   TestTheFutureCountFollowsTheLog
//	GUARD   TestTheNoteNamesNoRetentionItCannotSee
//	CONTROL TestControlACleanListGainsNoFutureStampNote
//	CONTROL TestControlAGetOfANormalRecordGainsNoFutureStampNote
//	CONTROL TestControlTheNoteIsSingularForOneAndPluralForMany
//
// BY VALUE: TestControlThePreFixBlobRenderedTheFutureDateAsOrdinaryMail reads
// the pinned pre-fix blob and requires that it contains the receivedStamp
// rendering (so the control reads the defect-bearing revision and not an
// unrelated one) while containing none of the future-stamp machinery. A stash
// control cannot answer this: reverting would remove futureStampNote and the
// package would fail to compile -- a build error measures nothing.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// : The pre-fix source, pinned as a LITERAL blob sha. Never `HEAD:` -- once this
// : commit lands, HEAD IS the fix and the control measures nothing.
const futureStampPreFixBlob = "ff951bcb51fce65b5467199bcb99ce076784db29"

// futureStampMailboxDir writes a real log holding one record stamped a century
// ahead beside one normally stamped, so every arm below measures both sides at
// once and cannot pass by the note being printed unconditionally.
func futureStampMailboxDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	future := time.Now().Add(100 * 365 * 24 * time.Hour).Unix()
	lines := `{"kind":"text","txid":"ahead-of-clock","text":"stamp is not the receipt time","received_at":` +
		strconv.FormatInt(future, 10) + "}\n" +
		`{"kind":"text","txid":"normal-stamp","text":"ordinary mail","received_at":` +
		strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10) + "}\n"
	if err := os.WriteFile(filepath.Join(dir, "messages.log"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func runSporeFutureStamp(t *testing.T, dir string, args ...string) string {
	t.Helper()
	// -dir must come BEFORE any positional id: Go's flag package stops parsing
	// at the first non-flag argument, so `mailbox get <id> -dir <dir>` makes
	// -dir a positional and the command refuses with "required". My first draft
	// appended it and both `get` arms failed on their own call shape, not on
	// the defect.
	full := append([]string{}, args[:min(2, len(args))]...)
	full = append(full, "-dir", dir)
	full = append(full, args[min(2, len(args)):]...)
	cmd := exec.Command(buildSporeBinary(t), full...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return string(out)
}

// ---------------------------------------------------------------------------
// THE GUARDS.
// ---------------------------------------------------------------------------

func TestTheListStatesThatAFutureStampIsNotTheReceiptTime(t *testing.T) {
	out := runSporeFutureStamp(t, futureStampMailboxDir(t), "mailbox", "list")
	if !strings.Contains(out, "ahead-of-clock") {
		t.Fatalf("the future-stamped row is not in the list at all:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "ahead of this machine's clock") {
		t.Fatalf("the list printed a future-stamped record as ordinary mail and said "+
			"nothing about the stamp not being the receipt time:\n%s", out)
	}
}

func TestTheGetSurfaceStatesTheSameFutureStampFact(t *testing.T) {
	out := runSporeFutureStamp(t, futureStampMailboxDir(t), "mailbox", "get", "ahead-of-clock")
	if !strings.Contains(strings.ToLower(out), "ahead of this machine's clock") {
		t.Fatalf("`mailbox get` on the future-stamped record said nothing about its "+
			"stamp, while `list` does -- the two surfaces disagree about one fact:\n%s", out)
	}
}

func TestTheFutureCountFollowsTheLog(t *testing.T) {
	// One future record and one normal record: the note must state ONE, not
	// "some", and must not count the normal record into it.
	out := runSporeFutureStamp(t, futureStampMailboxDir(t), "mailbox", "list")
	if !strings.Contains(out, "1 of the message(s)") {
		t.Fatalf("the future-stamp note does not state its count as 1 over a log "+
			"holding one future and one normal record:\n%s", out)
	}
}

func TestTheNoteNamesNoRetentionItCannotSee(t *testing.T) {
	// The note must not name a TTL: this process's -log-ttl is a default and a
	// daemon may run another. Naming a number would be the 1970-01-01 error
	// one field over.
	note := futureStampNote(1)
	for _, banned := range []string{"30-day", "30 day", "720h", "DefaultLogTTL"} {
		if strings.Contains(note, banned) {
			t.Fatalf("the future-stamp note names a retention value (%q) this surface "+
				"cannot see:\n%s", banned, note)
		}
	}
	if !strings.Contains(note, "RE-STAMPS") {
		t.Fatalf("the note does not say what happens to the stamp:\n%s", note)
	}
}

// ---------------------------------------------------------------------------
// THE CONTROLS.
// ---------------------------------------------------------------------------

func TestControlACleanListGainsNoFutureStampNote(t *testing.T) {
	dir := t.TempDir()
	lines := `{"kind":"text","txid":"normal","text":"ordinary","received_at":` +
		strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10) + "}\n"
	if err := os.WriteFile(filepath.Join(dir, "messages.log"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runSporeFutureStamp(t, dir, "mailbox", "list")
	if strings.Contains(strings.ToLower(out), "ahead of this machine's clock") {
		t.Fatalf("a log with no future stamp still got the future-stamp note, so the "+
			"note is printed unconditionally:\n%s", out)
	}
}

func TestControlAGetOfANormalRecordGainsNoFutureStampNote(t *testing.T) {
	dir := t.TempDir()
	lines := `{"kind":"text","txid":"normal","text":"ordinary","received_at":` +
		strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10) + "}\n"
	if err := os.WriteFile(filepath.Join(dir, "messages.log"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runSporeFutureStamp(t, dir, "mailbox", "get", "normal")
	if strings.Contains(strings.ToLower(out), "ahead of this machine's clock") {
		t.Fatalf("`get` on a normally stamped record printed the future-stamp note:\n%s", out)
	}
}

func TestControlTheFutureStampNoteReadsSingularForOneAndPluralForMany(t *testing.T) {
	one := futureStampNote(1)
	many := futureStampNote(3)
	if one == "" || many == "" {
		t.Fatal("the note is empty where it must speak")
	}
	if !strings.Contains(one, "message(s)") || !strings.Contains(one, "1 of the") {
		t.Fatalf("the singular note does not read as one record:\n%s", one)
	}
	if !strings.Contains(many, "3 of the") {
		t.Fatalf("the plural note does not carry its count:\n%s", many)
	}
	if futureStampNote(0) != "" {
		t.Fatalf("a zero count produced a note: %q", futureStampNote(0))
	}
}

// ---------------------------------------------------------------------------
// NEGATIVE CONTROL, BY VALUE.
// ---------------------------------------------------------------------------

func TestControlThePreFixBlobRenderedTheFutureDateAsOrdinaryMail(t *testing.T) {
	out, err := exec.Command("git", "cat-file", "blob", futureStampPreFixBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pre-fix blob %s; a control that cannot run measures "+
			"nothing: %v", futureStampPreFixBlob, err)
	}
	src := string(out)
	// The control must be reading the DEFECT-BEARING revision, proved by the
	// fix it does carry.
	if !strings.Contains(src, "received-time unrecorded") {
		t.Fatalf("blob %s does not carry receivedStamp's own undated fix, so it is "+
			"not the revision this defect was measured on", futureStampPreFixBlob)
	}
	for _, marker := range []string{"futureStampNote", "FutureStamped", "ahead of this machine"} {
		if strings.Contains(src, marker) {
			t.Fatalf("the pre-fix blob already carries %q, so the guard is not "+
				"measuring a defect that existed", marker)
		}
	}
	// And the defect itself must be visible in the pre-fix source: the only
	// retention note it prints is keyed on an UNRECORDED time.
	if !strings.Contains(src, "undatedRetentionNote(undated)") {
		t.Fatalf("the pre-fix blob does not print the undated note this defect sits " +
			"beside; the control is reading the wrong revision")
	}
}
