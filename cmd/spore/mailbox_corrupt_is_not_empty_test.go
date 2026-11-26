// An empty inbox and an unreadable log are different facts, and the surface a
// recipient checks first drew no distinction between them.
//
// THE DEFECT
// ----------
// internal/mailbox tolerates corruption BY DESIGN: readAll() skips any line
// that is neither decryptable nor valid JSON and counts it in `corrupt`, with
// the comment "a crash mid-write can no longer brick the mailbox". That
// tolerance is right. The step after it was missing.
//
// MessageLog.CorruptLines() states its own purpose -- "a health signal for the
// daemon log" -- and Mailbox.CorruptLogLines() wraps it for callers outside the
// package. MEASURED at HEAD: both had ZERO production callers. The only
// non-test occurrences in the tree were the two definitions plus a struct
// comment. The counter was computed on every read and read by nothing.
//
// MEASURED at HEAD, with three lines that are neither decryptable nor valid
// JSON in messages.log:
//
//	All()          -> 0 messages, err = nil
//	CorruptLines() -> 3
//	Count()        -> 0
//	`spore mailbox list -dir ...` printed:  no messages
//
// A recipient whose whole log is unreadable is told they have no mail. They in
// fact have mail a key cannot open -- what a rotated, restored or mistyped
// mailbox key produces, and what a partial write produces. The one surface they
// consult reported the opposite of the truth, in the same words as a mailbox
// that had never received anything.
//
// This is defect class #1 on this lane (ABSENT != ZERO): "probed, found
// nothing" and "could not probe" must never render identically.
//
// WHAT IS AND IS NOT CLAIMED
// --------------------------
// The inbox is not made trustworthy here. Corrupt lines stay skipped, the count
// is not a repair, and nothing is decrypted that could not be decrypted before.
// The claim is only that the operator is TOLD, so "no messages" stops meaning
// two things. The command still exits 0 -- refusing to run would take the
// mailbox away from someone who can still receive new mail.
//
// THE GUARDS BELOW FAIL ON THE PRE-FIX TREE. The controls pass on BOTH trees,
// so a control cannot be mistaken for a guard and a red suite cannot be blamed
// on the harness.
//
// Own error, recorded because it shaped this file: my first draft of this guard
// re-implemented the empty-inbox branch inside the test ("listMailboxDir") and
// asserted against its own copy. That would have proven nothing -- the real
// command could have stayed broken while the copy passed. Every arm below calls
// the shipping `mailboxList` itself.
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// corruptTestMailbox mints a mailbox in a temp dir and returns its data dir.
func corruptTestMailbox(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := mailbox.Open(dir, nil); err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}
	return dir
}

// appendCorruptLines writes lines openLine() cannot open and json cannot
// unmarshal into -- what a partial write or a foreign key leaves behind.
func appendCorruptLines(t *testing.T, dir string, lines ...string) {
	t.Helper()
	path := filepath.Join(dir, "messages.log")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	defer f.Close()
	for _, s := range lines {
		if _, err := f.WriteString(s + "\n"); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
}

// runMailboxList drives the SHIPPING command with stdout captured.
func runMailboxList(t *testing.T, dir string) string {
	t.Helper()
	return captureApprovalTestOutput(t, func() {
		mailboxList([]string{"-dir", dir})
	})
}

// ---------------------------------------------------------------- the guards

// TestCorruptOnlyLogDoesNotReadAsAnEmptyInbox is the pin.
func TestCorruptOnlyLogDoesNotReadAsAnEmptyInbox(t *testing.T) {
	dir := corruptTestMailbox(t)
	appendCorruptLines(t, dir, "GARBAGE-ONE", "GARBAGE-TWO", "GARBAGE-THREE")

	out := runMailboxList(t, dir)
	trimmed := strings.TrimSpace(out)

	if trimmed == "no messages" {
		t.Fatalf("a log whose every line is unreadable rendered exactly like a "+
			"mailbox that never received anything: %q. The counter that "+
			"distinguishes them (CorruptLines) is computed and read by nothing, "+
			"so a recipient holding unopenable mail is told they have no mail.",
			trimmed)
	}
	if !strings.Contains(out, "could not be decrypted or parsed") {
		t.Fatalf("the surface did not say the lines could not be read: %q", out)
	}
	if !strings.Contains(out, "3 log line(s)") {
		t.Fatalf("the surface did not state how many lines were skipped: %q", out)
	}
}

// TestTheStatedSkipCountIsTheLogsOwnNumber proves the figure tracks the file,
// so it cannot be a constant that merely happens to be non-zero.
func TestTheStatedSkipCountIsTheLogsOwnNumber(t *testing.T) {
	dir := corruptTestMailbox(t)
	appendCorruptLines(t, dir, "A", "B")

	out := runMailboxList(t, dir)
	if !strings.Contains(out, "2 log line(s)") {
		t.Fatalf("two unreadable lines were not reported as two: %q", out)
	}

	appendCorruptLines(t, dir, "C")
	out = runMailboxList(t, dir)
	if !strings.Contains(out, "3 log line(s)") {
		t.Fatalf("the skip count does not follow the log: %q", out)
	}
}

// TestControlTheCorruptCountSurvivesAReload pins that the figure is about the
// LOG, not about in-memory state left by the test: a fresh process re-reads the
// file and must reach the same conclusion.
//
// CONTROL, not a guard -- MEASURED: this arm PASSES on the pinned pre-fix tree,
// because CorruptLogLines() already existed and already counted correctly. The
// defect was that nothing CALLED it. An arm that passes pre-fix cannot be a
// guard, so it sits here rather than propping up the guard count.
func TestControlTheCorruptCountSurvivesAReload(t *testing.T) {
	dir := corruptTestMailbox(t)
	appendCorruptLines(t, dir, "JUNK-A", "JUNK-B")

	m, err := mailbox.Open(dir, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := m.List(); err != nil {
		t.Fatalf("List: %v", err)
	}
	if got := m.CorruptLogLines(); got != 2 {
		t.Fatalf("a reopened mailbox counted %d skipped line(s), want 2: the "+
			"figure does not come from the file", got)
	}
}

// ----------------------------------------------------------------- controls

// TestControlAHealthyEmptyInboxStillSaysNoMessages keeps the common case
// byte-identical. Passes on BOTH trees.
func TestControlAHealthyEmptyInboxStillSaysNoMessages(t *testing.T) {
	dir := corruptTestMailbox(t)
	if out := strings.TrimSpace(runMailboxList(t, dir)); out != "no messages" {
		t.Fatalf("an empty, uncorrupted mailbox no longer reads as empty: %q", out)
	}
}

// TestControlReadableMessagesAreUnaffected keeps the success path honest: the
// new branch must not fire merely because the log was opened. A legacy
// plaintext JSON line is accepted by readAll (migration path), so this needs no
// encryption plumbing.
func TestControlReadableMessagesAreUnaffected(t *testing.T) {
	dir := corruptTestMailbox(t)
	appendCorruptLines(t, dir,
		`{"kind":"text","txid":"legacy-readable-1","text":"hello there"}`)

	out := runMailboxList(t, dir)
	if strings.Contains(out, "could not be decrypted or parsed") {
		t.Fatalf("a readable log was reported as unreadable: %q", out)
	}
	if !strings.Contains(out, "legacy-readable-1") {
		t.Fatalf("the readable message did not render: %q", out)
	}
}

// TestControlTheCounterStartsAtZero pins the initial state, so a non-zero
// cannot be manufactured by opening a log.
func TestControlTheCounterStartsAtZero(t *testing.T) {
	dir := corruptTestMailbox(t)
	m, err := mailbox.Open(dir, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := m.List(); err != nil {
		t.Fatalf("List: %v", err)
	}
	if n := m.CorruptLogLines(); n != 0 {
		t.Fatalf("a freshly opened mailbox reports %d skipped line(s)", n)
	}
}
