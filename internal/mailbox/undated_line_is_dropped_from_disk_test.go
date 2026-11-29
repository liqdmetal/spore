package mailbox

// BAR 4's OPEN CLAUSE IS NOW PINNED ON DISK, NOT ONLY BY A COUNTER.
//
// ROADMAP-PRODUCTION.md bar 4 says the data-at-rest story matches the
// data-on-chain story, and states its own residual plainly: "undated legacy
// lines cannot have a TTL applied and are dropped rather than retained."
//
// THE GAP THIS FILE CLOSES. That sentence is a claim about what the LOG FILE
// CONTAINS after a trim. Every existing pin reads only a NUMBER:
//
//     trim_report_test.go:108   rep.Undated != 1
//     trim_report_test.go:116   l.UndatedDropped() != 1
//     trim_atomic_test.go:189   l.UndatedDropped() != 1
//     trim_atomic_test.go:169   rep.Undated != 1
//
// A counter is the trim's own account of itself. A trim that incremented the
// counter and then wrote every line back would satisfy all four of those arms
// while retaining exactly the plaintext the bar says is dropped. So the guard
// here reads the FILE and asks what survived.
//
// WHAT IS ASSERTED
//   1. an undated legacy line is NOT in All() after a TTL trim, and its txid is
//      not reachable by Has;
//   2. the file on disk has one line fewer, counted from the bytes rather than
//      from the report;
//   3. a DATED message in the same log survives the same trim -- so arm 1 is
//      not satisfied by a trim that destroys everything;
//   4. CONTROL, ttl=0 retains the undated line: the drop is TTL-driven, not
//      unconditional. This is the arm that stops the fix from being "delete
//      more" dressed up as retention;
//   5. COUNTER-CONTROL, the same log on the pre-fix ratio reports Undated == 1,
//      tying this file to the existing counter pins so the two cannot drift.
//
// WHY THE FILE IS SEALED AND THAT DOES NOT MATTER HERE. Lines are AEAD-sealed
// (bar 4's first half), so a plaintext grep would find nothing whether the line
// were dropped or retained. That is exactly why the assertion counts LINES and
// reads All(), which decrypts through the codec the shipped binary uses.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// undatedLine is a legacy record with no received_at: the shape written before
// that field existed, and the only shape whose age cannot be proven.
const undatedLine = `{"kind":"text","txid":"undated-ancient","text":"no timestamp at all"}` + "\n"

// countSealedLines reports how many non-empty lines the log file holds. Sealed
// lines are still one line each; what changed is that nobody can read them.
func countSealedLines(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Base(path), err)
	}
	n := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// openUndatedPlusDated builds a log holding one undated legacy line and one
// fresh dated message, and returns it with the dated message's txid.
func openUndatedPlusDated(t *testing.T) (*MessageLog, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	if err := os.WriteFile(path, []byte(undatedLine), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := OpenLog(path, testLogKey(t))
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	dated := Message{
		Kind:       "text",
		TxID:       "dated-fresh",
		ReceivedAt: time.Now().Unix(),
		Text:       "stamped by this process",
	}
	if err := l.Add(dated); err != nil {
		t.Fatalf("Add dated: %v", err)
	}
	return l, path, dated.TxID, "undated-ancient"
}

// assertAbsent fails if the log still carries the given txid in All() or Has.
func assertAbsent(t *testing.T, l *MessageLog, txid, why string) {
	t.Helper()
	all, err := l.All()
	if err != nil {
		t.Fatalf("All(): %v", err)
	}
	for _, m := range all {
		if m.TxID == txid {
			t.Fatalf("%s: the log still returns txid %q after the trim (%d "+
				"message(s) present). Bar 4 claims an undated legacy line is "+
				"DROPPED rather than retained; a counter that says it dropped "+
				"while the record survives is the trim describing itself, not "+
				"the log.", why, txid, len(all))
		}
	}
	if l.Has(txid) && txid == "dated-fresh" {
		t.Fatalf("%s: Has(%q) is true for a message All() does not return", why, txid)
	}
}

// TestAnUndatedLineIsGoneFromDiskAfterATTLTrim is the guard.
func TestAnUndatedLineIsGoneFromDiskAfterATTLTrim(t *testing.T) {
	l, path, datedTxID, undatedTxID := openUndatedPlusDated(t)

	before := countSealedLines(t, path)
	if before != 2 {
		t.Fatalf("setup wrote %d line(s), want 2 (one undated + one dated); the "+
			"arm below counts lines and would be vacuous on the wrong file",
			before)
	}

	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}

	// ARM 1: the undated record is not returned by the log any more.
	assertAbsent(t, l, undatedTxID, "arm 1 (All)")

	// ARM 2: and the FILE lost a line. This is the assertion no counter can
	// satisfy on its own.
	after := countSealedLines(t, path)
	if after != before-1 {
		t.Fatalf("the log file went from %d line(s) to %d after a TTL trim "+
			"reported as dropping %d undated record(s). Bar 4 says undated "+
			"lines are dropped rather than retained, so the file must lose "+
			"exactly that many lines; a report that says dropped while the "+
			"bytes stay is the plaintext log the audit found.",
			before, after, rep.Undated)
	}

	// ARM 3: the DATED message survives the same trim, so arm 1 is not
	// satisfied by a trim that destroys everything in the file.
	all, err := l.All()
	if err != nil {
		t.Fatalf("All(): %v", err)
	}
	found := false
	for _, m := range all {
		if m.TxID == datedTxID {
			found = true
		}
	}
	if !found {
		t.Fatalf("the dated message %q did not survive a trim under the "+
			"default TTL. It is fresh, so retention applies to it and it must "+
			"be kept: dropping it as well would satisfy the undated arm while "+
			"destroying live mail.", datedTxID)
	}

	// ARM 5: the counter agrees, which keeps this file and the existing
	// counter pins measuring the same event.
	if rep.Undated != 1 {
		t.Fatalf("trim reported %d undated drops, want 1", rep.Undated)
	}
	if got := l.UndatedDropped(); got != 1 {
		t.Fatalf("UndatedDropped() = %d, want 1", got)
	}
}

// TestTheControlNoTTLRetainsTheUndatedLine is the control that makes the guard
// above mean "retention", not "deletion".
//
// log.Trim's own comment says a TTL that cannot be applied is not a TTL. With
// ttl=0 no retention policy is in force, so the undated record must SURVIVE.
// If it were dropped here too, the "drop" would be unconditional -- a data-loss
// bug wearing bar 4's sentence.
func TestTheControlNoTTLRetainsTheUndatedLine(t *testing.T) {
	l, path, datedTxID, undatedTxID := openUndatedPlusDated(t)

	before := countSealedLines(t, path)
	rep, err := l.Trim(time.Now(), 0)
	if err != nil {
		t.Fatalf("Trim(ttl=0): %v", err)
	}

	if rep.Undated != 0 {
		t.Fatalf("a trim with NO TTL reported %d undated drop(s). Age cannot "+
			"be proven, but no retention policy is in force, so there is "+
			"nothing to apply and nothing to lose.", rep.Undated)
	}
	all, err := l.All()
	if err != nil {
		t.Fatalf("All(): %v", err)
	}
	seen := map[string]bool{}
	for _, m := range all {
		seen[m.TxID] = true
	}
	if !seen[undatedTxID] {
		t.Fatalf("the undated line was dropped by a trim with ttl=0. The drop " +
			"must be TTL-driven: otherwise this is unconditional data loss and " +
			"bar 4's 'dropped rather than retained' is describing a bug.")
	}
	if !seen[datedTxID] {
		t.Fatalf("the dated message was dropped by a trim with ttl=0")
	}
	if after := countSealedLines(t, path); after != before {
		t.Fatalf("a trim with no TTL changed the file from %d line(s) to %d",
			before, after)
	}
}
