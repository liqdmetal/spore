// A list of SURVIVORS is not a list of the LOG, and the partial case said nothing.
//
// THE DEFECT
// ----------
// internal/mailbox tolerates corruption by design: readAll() skips any line it
// can neither decrypt nor parse and counts it in `corrupt`. That is right — a
// partial write must not brick the mailbox.
//
// `spore mailbox list` already reports the skipped count in the EMPTY case
// (pinned by mailbox_corrupt_is_not_empty_test.go). The NON-EMPTY case prints
// its rows and said nothing at all.
//
// MEASURED 2026-12-03 at 8f00a13 by driving the shipping `mailboxList` over a
// mailbox whose log held 2 real messages plus 3 garbage lines:
//
//      List()             -> 2 messages, err = nil
//      CorruptLogLines()  -> 3
//      output             -> the header plus two rows, no mention of the 3
//
// A reader holding two readable messages and three unopenable ones saw a
// complete-looking inbox of two. That is the same defect class the empty-case
// fix closed, one state further along: the operator is told the count without
// being told it is not the whole count.
//
// WHAT IS AND IS NOT CLAIMED
// --------------------------
// Nothing is decrypted that could not be decrypted before, and the rows are
// untouched. The claim is only that the count is now stated as a count of the
// READABLE log rather than as the inbox.
//
// GUARDS (FAIL on the pre-fix tree) vs CONTROLS (pass on BOTH)
// -----------------------------------------------------------
//   GUARD   TestPartialCorruptionDoesNotReadAsACompleteInbox
//   GUARD   TestThePartialSkipCountIsStatedBesideTheRows
//   GUARD   TestThePartialSkipCountFollowsTheLog
//   CONTROL TestControlACleanListGainsNoCorruptClause
//   CONTROL TestControlAnEmptyUncorruptedInboxStillSaysNoMessages
//   CONTROL TestControlACorruptOnlyLogStillSaysItIsAllCorrupt
//
// Every arm drives the SHIPPING command. The sibling file records why that
// matters: a first draft there re-implemented the empty branch inside the test
// and asserted against its own copy.

package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// seedReadableMessages writes n real messages into the mailbox's own ENCRYPTED
// log, through the same LogKey/OpenLog/Add path the daemon writes with -- so the
// rows under test are genuinely mail rather than a fixture this test invented.
//
// Deliberately not hand-written JSON lines: a plaintext line would exercise the
// legacy-migration branch instead of the encrypted one, and the defect being
// pinned is about a list that found real mail.
func seedReadableMessages(t *testing.T, dir string, n int) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatalf("read mailbox key: %v", err)
	}
	priv, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(priv) != 32 {
		t.Fatalf("decode mailbox key: %v (len %d)", err, len(priv))
	}
	logKey, err := mailbox.LogKey(priv)
	if err != nil {
		t.Fatalf("log key: %v", err)
	}
	l, err := mailbox.OpenLog(filepath.Join(dir, "messages.log"), logKey)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	for i := 0; i < n; i++ {
		msg := mailbox.Message{
			Kind:       "text",
			TxID:       "tx-" + string(rune('a'+i)),
			Text:       "readable message",
			ReceivedAt: 1_700_000_000,
		}
		if err := l.Add(msg); err != nil {
			t.Fatalf("add message %d: %v", i, err)
		}
	}
	// Prove the seed landed: a helper that silently wrote nothing would make
	// every guard below pass on an empty inbox.
	if m, err := mailbox.Open(dir, nil); err == nil {
		if got, _ := m.Count(); got != n {
			t.Fatalf("seeded %d message(s) but the mailbox reports %d", n, got)
		}
	}
}

// ---------------------------------------------------------------- the guards

// TestPartialCorruptionDoesNotReadAsACompleteInbox is the pin.
func TestPartialCorruptionDoesNotReadAsACompleteInbox(t *testing.T) {
	dir := corruptTestMailbox(t)
	seedReadableMessages(t, dir, 2)
	appendCorruptLines(t, dir, "GARBAGE-ONE", "GARBAGE-TWO", "GARBAGE-THREE")

	out := runMailboxList(t, dir)

	if !strings.Contains(out, "3 log line(s)") {
		t.Fatalf("a log with 2 readable messages and 3 skipped lines rendered "+
			"without stating the 3 skipped lines, so the two rows read as the "+
			"whole inbox: %q", out)
	}
	if !strings.Contains(out, "tx-") {
		t.Fatalf("the readable messages vanished from the list: %q", out)
	}
}

// TestThePartialSkipCountIsStatedBesideTheRows pins the wording that makes the
// verdict honest: the printed list is named as a subset.
func TestThePartialSkipCountIsStatedBesideTheRows(t *testing.T) {
	dir := corruptTestMailbox(t)
	seedReadableMessages(t, dir, 2)
	appendCorruptLines(t, dir, "X", "Y")

	out := runMailboxList(t, dir)

	if !strings.Contains(out, "not the whole log") {
		t.Fatalf("the surface stated a skipped count without saying the rows "+
			"above are not all of the log: %q", out)
	}
	if !strings.Contains(out, "2 message(s)") {
		t.Fatalf("the surface did not state how many messages it listed: %q", out)
	}
}

// TestThePartialSkipCountFollowsTheLog proves the figure tracks the FILE, so it
// cannot be a constant that merely happens to be non-zero.
func TestThePartialSkipCountFollowsTheLog(t *testing.T) {
	dir := corruptTestMailbox(t)
	seedReadableMessages(t, dir, 2)
	appendCorruptLines(t, dir, "A", "B")

	if out := runMailboxList(t, dir); !strings.Contains(out, "2 log line(s)") {
		t.Fatalf("two skipped lines were not reported as two: %q", out)
	}
	appendCorruptLines(t, dir, "C")
	if out := runMailboxList(t, dir); !strings.Contains(out, "3 log line(s)") {
		t.Fatalf("the skip count does not follow the log: %q", out)
	}
}

// ---------------------------------------------------------------- controls

// TestControlACleanListGainsNoCorruptClause keeps the healthy case quiet: a
// clause printed on every list would train everyone to ignore it.
func TestControlACleanListGainsNoCorruptClause(t *testing.T) {
	dir := corruptTestMailbox(t)
	seedReadableMessages(t, dir, 2)

	out := runMailboxList(t, dir)
	if strings.Contains(out, "could not be decrypted") {
		t.Fatalf("an uncorrupted log drew a corruption clause: %q", out)
	}
	if !strings.Contains(out, "tx-") {
		t.Fatalf("the readable messages vanished from a clean list: %q", out)
	}
}

// TestControlAnEmptyUncorruptedInboxStillSaysNoMessages keeps the common case
// byte-identical to what shipped.
func TestControlAnEmptyUncorruptedInboxStillSaysNoMessages(t *testing.T) {
	dir := corruptTestMailbox(t)
	if out := strings.TrimSpace(runMailboxList(t, dir)); out != "no messages" {
		t.Fatalf("an empty, uncorrupted mailbox no longer reads as empty: %q", out)
	}
}

// TestControlACorruptOnlyLogStillSaysItIsAllCorrupt pins the state the earlier
// fix closed, so this change cannot have regressed it.
func TestControlACorruptOnlyLogStillSaysItIsAllCorrupt(t *testing.T) {
	dir := corruptTestMailbox(t)
	appendCorruptLines(t, dir, "G1", "G2")

	out := runMailboxList(t, dir)
	if strings.TrimSpace(out) == "no messages" {
		t.Fatalf("a wholly unreadable log read as an empty inbox: %q", out)
	}
	if !strings.Contains(out, "2 log line(s)") {
		t.Fatalf("a wholly unreadable log did not state its skip count: %q", out)
	}
}
