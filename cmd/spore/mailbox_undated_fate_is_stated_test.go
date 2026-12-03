package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A ROW THAT IS GUARANTEED TO BE DESTROYED IS NOT ORDINARY MAIL.
//
// THE DEFECT
// ----------
// MessageLog.Trim drops every message whose age it cannot prove, and its own
// comment says why: "age unprovable: a TTL that cannot be applied is not a
// TTL" (internal/mailbox/log.go, the `m.ReceivedAt <= 0` branch). That is the
// correct retention decision.
//
// The display side had already been fixed to stop INVENTING a date for such a
// record -- receivedStamp prints "received-time unrecorded" instead of
// 1970-01-01 (cmd/spore/mailboxcmd.go, pinned by mailbox_undated_render_test.go).
// So the VALUE was honest and the CONSEQUENCE was still missing: the recipient
// was shown the record as ordinary inbox contents with no indication that the
// next rotation deletes it.
//
// MEASURED 2026-12-13 against the built binary at HEAD 5c0a295 (blob
// 34124cef for cmd/spore/mailboxcmd.go), over a log holding one undated legacy
// line beside one dated line:
//
//	$ spore mailbox list -dir <dir>
//	#   kind  received(utc)      topo       cid/txid            bytes  preview
//	0   text  2026-11-18 11:06   0          dated-fresh             0  has a real stamp
//	1   text  received-time unrecorded 0          undated-ancient         0  no timestamp at all
//
// and nothing else. `mailbox get <undated>` printed the record plus the
// unsigned-signer line and also said nothing. Both surfaces held the fact --
// Trim's drop rule is in the same tree -- and neither stated it.
//
// WHAT IS AND IS NOT CLAIMED
// --------------------------
// The fix does not change what is read, decrypted, listed or retained. It adds
// one sentence naming the fate, and it deliberately does NOT name a TTL: this
// command opens its own Mailbox and the retention the daemon applies comes from
// another process's -log-ttl, which is not persisted to the data dir. Naming a
// number here would be the same error class as printing 1970-01-01 -- a
// specific, confident answer to a question this surface cannot see. The note
// states the consequences under retention AND under -log-ttl 0, and says which
// it is not inferring.
//
// GUARDS (FAIL on the pre-fix tree) vs CONTROLS (pass on BOTH)
// -----------------------------------------------------------
//	GUARD   TestTheListStatesTheFateOfAnUndatedRecord
//	GUARD   TestTheGetSurfaceStatesTheSameFate
//	GUARD   TestTheUndatedCountFollowsTheLog
//	GUARD   TestTheNoteDoesNotGuessARetentionItCannotSee
//	CONTROL TestControlACleanListGainsNoRetentionNote
//	CONTROL TestControlAGetOfADatedRecordGainsNoRetentionNote
//	CONTROL TestControlTheNoteIsSingularForOneAndPluralForMany
//
// BY VALUE: TestThePreFixBlobStatedTheDateButNotTheFate reads blob 34124cef and
// requires that it contains the receivedStamp fix (so the control is reading
// the FIXED-VALUE, defect-bearing revision and not an unrelated one) while
// containing none of the fate machinery. A stash control cannot answer this:
// the pre-fix file has no undatedRetentionNote, so reverting would fail on an
// undefined name -- a build error measures nothing.

// undatedFateMailboxDir writes a real log holding one undated legacy plaintext
// line and one dated one, so every arm below measures both sides at once and
// cannot pass by the note being printed unconditionally.
func undatedFateMailboxDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	lines := `{"kind":"text","txid":"undated-ancient","text":"no timestamp at all"}` + "\n" +
		`{"kind":"text","txid":"dated-fresh","text":"has a real stamp","received_at":1795000000}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "messages.log"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// runList drives the SHIPPING command, not a copy of it.
func runUndatedFateList(t *testing.T, dir string) string {
	t.Helper()
	return capturePrinted(t, func() { mailboxList([]string{"-dir", dir}) })
}

// ---------------------------------------------------------------- the guards

// TestTheListStatesTheFateOfAnUndatedRecord is the pin.
func TestTheListStatesTheFateOfAnUndatedRecord(t *testing.T) {
	dir := undatedFateMailboxDir(t)

	out := runUndatedFateList(t, dir)

	if !strings.Contains(out, "no recorded received time") {
		t.Fatalf("a log holding an undated record was listed without stating that no "+
			"retention policy can be applied to it:\n%s", out)
	}
	if !strings.Contains(out, "DROPS") && !strings.Contains(out, "drops") {
		t.Fatalf("the list did not state that a mailbox running with a retention "+
			"destroys the undated record at its next rotation:\n%s", out)
	}
	if !strings.Contains(out, "unrecoverable") {
		t.Fatalf("the list did not state that the dropped bytes cannot be recovered, "+
			"which is the part an operator has to act on:\n%s", out)
	}
	// The rows themselves must still be there: this is a sentence beside the
	// inbox, not a filter.
	if !strings.Contains(out, "dated-fresh") || !strings.Contains(out, "undated-ancient") {
		t.Fatalf("the fix changed which messages are listed:\n%s", out)
	}
}

// TestTheGetSurfaceStatesTheSameFate pins the second surface. `get` is the view
// a recipient uses to read one message, and it showed the record with no
// mention of its fate at all.
func TestTheGetSurfaceStatesTheSameFate(t *testing.T) {
	dir := undatedFateMailboxDir(t)

	out := capturePrinted(t, func() { mailboxGet([]string{"-dir", dir, "undated-ancient"}) })

	if !strings.Contains(out, "no recorded received time") {
		t.Fatalf("mailbox get showed an undated record without stating that no "+
			"retention policy can be applied to it:\n%s", out)
	}
	if !strings.Contains(out, "DROPS") && !strings.Contains(out, "drops") {
		t.Fatalf("mailbox get did not state the record's fate at the next rotation:\n%s", out)
	}
}

// TestTheUndatedCountFollowsTheLog proves the figure tracks the FILE, so it
// cannot be a constant that merely happens to be non-zero.
func TestTheUndatedCountFollowsTheLog(t *testing.T) {
	dir := undatedFateMailboxDir(t)
	if out := runUndatedFateList(t, dir); !strings.Contains(out, "1 of the message(s)") {
		t.Fatalf("one undated record was not counted as one:\n%s", out)
	}

	extra := `{"kind":"text","txid":"undated-second","text":"also no stamp"}` + "\n"
	f, err := os.OpenFile(filepath.Join(dir, "messages.log"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(extra); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if out := runUndatedFateList(t, dir); !strings.Contains(out, "2 of the message(s)") {
		t.Fatalf("the undated count does not follow the log:\n%s", out)
	}
}

// TestTheNoteDoesNotGuessARetentionItCannotSee pins the honesty of the sentence
// itself. `mailbox list` opens its own Mailbox; the retention actually enforced
// belongs to whichever process runs -log-ttl, and that flag is not persisted to
// the data dir. So naming a duration here would be a confident answer this
// surface cannot support -- the same error as publishing 1970-01-01 for an
// absent timestamp.
func TestTheNoteDoesNotGuessARetentionItCannotSee(t *testing.T) {
	note := undatedRetentionNote(1)

	if !strings.Contains(note, "-log-ttl") {
		t.Fatalf("the note states a retention outcome without naming the setting it "+
			"depends on, so the reader cannot check which case applies: %q", note)
	}
	if !strings.Contains(note, "cannot see") {
		t.Fatalf("the note does not say it is unable to observe the retention in "+
			"force, so the reader will take it as a measured fact: %q", note)
	}
	// No duration may appear. The default is 30 days, and printing it would be
	// exactly the guess this arm exists to forbid.
	for _, bad := range []string{"30 day", "720h", "30d", "DefaultLogTTL"} {
		if strings.Contains(note, bad) {
			t.Fatalf("the note names a retention duration (%q) that this process "+
				"cannot observe: %q", bad, note)
		}
	}
}

// ---------------------------------------------------------------- controls

// TestControlACleanListGainsNoRetentionNote keeps the healthy case byte-quiet:
// a clause printed on every list would train everyone to ignore it.
func TestControlACleanListGainsNoRetentionNote(t *testing.T) {
	dir := t.TempDir()
	line := `{"kind":"text","txid":"dated-only","text":"stamped","received_at":1795000000}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "messages.log"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	out := runUndatedFateList(t, dir)

	if strings.Contains(out, "no recorded received time") {
		t.Fatalf("a fully dated log drew a retention-fate clause:\n%s", out)
	}
	if !strings.Contains(out, "dated-only") {
		t.Fatalf("the dated message vanished from the list:\n%s", out)
	}
}

// TestControlAGetOfADatedRecordGainsNoRetentionNote is the same control on the
// other surface.
func TestControlAGetOfADatedRecordGainsNoRetentionNote(t *testing.T) {
	dir := undatedFateMailboxDir(t)

	out := capturePrinted(t, func() { mailboxGet([]string{"-dir", dir, "dated-fresh"}) })

	if strings.Contains(out, "no recorded received time") {
		t.Fatalf("reading a DATED record drew the undated fate clause:\n%s", out)
	}
	if !strings.Contains(out, "2026-11-18") {
		t.Fatalf("the dated record lost its real timestamp:\n%s", out)
	}
}

// TestControlTheNoteIsSingularForOneAndPluralForMany keeps the grammar honest
// in both directions, so a one-record `get` does not read as boilerplate.
func TestControlTheNoteIsSingularForOneAndPluralForMany(t *testing.T) {
	one := undatedRetentionNote(1)
	if !strings.Contains(one, "has no recorded") || !strings.Contains(one, "applied to it") {
		t.Fatalf("the one-record sentence is not singular: %q", one)
	}
	many := undatedRetentionNote(3)
	if !strings.Contains(many, "have no recorded") || !strings.Contains(many, "applied to them") {
		t.Fatalf("the many-record sentence is not plural: %q", many)
	}
	if got := undatedRetentionNote(0); got != "" {
		t.Fatalf("a zero count produced a sentence about nothing: %q", got)
	}
}

// ---------------------------------------------------------------- by value

// TestThePreFixBlobStatedTheDateButNotTheFate is the BY-VALUE control. It reads
// the PRE-FIX blob and requires that it carries the receivedStamp fix -- so this
// arm is reading the revision that has the honest VALUE and lacks the
// CONSEQUENCE, which is the defect -- while carrying none of the fate
// machinery.
func TestThePreFixBlobStatedTheDateButNotTheFate(t *testing.T) {
	const preFixBlob = "34124cefa8b2766ce83754075ff3a84a63785178"
	out, err := exec.Command("git", "cat-file", "blob", preFixBlob).Output()
	if err != nil {
		t.Skipf("git unavailable for by-value control: %v", err)
	}
	src := string(out)

	// The defect-bearing half: the renderer ALREADY refused to invent a date.
	// If this marker is absent, the blob is the wrong revision and the arm is
	// measuring a different bug.
	if !strings.Contains(src, `"received-time unrecorded"`) {
		t.Fatal("pre-fix blob must already render an absent timestamp as " +
			"\"received-time unrecorded\"; if it does not, this control is reading " +
			"a revision before the date fix and cannot show the fate was the gap")
	}
	// And none of the fate machinery existed.
	for _, marker := range []string{"undatedRetentionNote", "plural(", "no recorded received time"} {
		if strings.Contains(src, marker) {
			t.Fatalf("pre-fix blob must contain no %q; if it does, this control is "+
				"comparing against the wrong revision", marker)
		}
	}
}

// TestTheFateSentenceIsOneRenderingForBothSurfaces pins that list and get read
// the SAME helper, so they cannot state one retention fact two ways -- the
// reason receivedStamp exists for the timestamp.
func TestTheFateSentenceIsOneRenderingForBothSurfaces(t *testing.T) {
	src, err := os.ReadFile("mailboxcmd.go")
	if err != nil {
		t.Fatalf("read mailboxcmd.go: %v", err)
	}
	body := string(src)
	if n := strings.Count(body, "undatedRetentionNote(undated)"); n != 2 {
		t.Fatalf("expected exactly 2 call sites (list and get) reading the shared "+
			"helper, found %d; a hand-written second sentence is how one fact gets "+
			"stated two ways", n)
	}
	// The mailbox package must not own this wording either: the note is a
	// CLI-facing statement about retention, and duplicating it there would give
	// two sources again.
	if m, err := os.ReadFile(filepath.Join("..", "..", "internal", "mailbox", "log.go")); err == nil {
		if strings.Contains(string(m), "no recorded received time") {
			t.Fatal("the CLI fate sentence was duplicated into internal/mailbox; it " +
				"must have one rendering")
		}
	}
}
