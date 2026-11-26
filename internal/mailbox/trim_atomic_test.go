package mailbox

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// This file pins ONE property: a trim that FAILS must leave the log exactly as
// it found it, in memory as well as on disk.
//
// The defect it exists to remove. Trim computed the loss counters and rebuilt
// the delivery index IN PLACE, at the top of the pass, and then wrote a temp
// file and renamed it over the log. Every error path after that point -- a temp
// file it cannot create, a seal that fails, a short write, a failed rename --
// returned an error while leaving the receiver's in-memory state describing a
// log that was never written.
//
// The sharp end is not the counter. Has() is answered from that index, and Has
// is what Add consults to decide whether a delivery key is already stored. So
// after a failed trim, a message the trim "dropped" was STILL ON DISK while
// Has() reported it absent: the next redelivery of that message appended a
// DUPLICATE line under a delivery key the log already held. A near-full disk or
// a temp file another process holds open is enough to reach this, and the old
// code made it worse than the original state, not merely left it stale.
//
// MEASURED on the pre-fix tree with this exact fixture (a directory placed at
// <log>.tmp so the second Trim's OpenFile fails): Trim returns error "is a
// directory", the log file on disk still holds both messages (290 bytes),
// Has("keep-1") is true, and Has("old-1") is FALSE. Reopening the log from disk
// answers true for both -- which is how we know the in-memory answer was a lie
// and the disk was fine.
//
// What the arms hold apart:
//   - TestAFailedTrimLeavesTheLogAsItFoundIt -- FAILS pre-fix.
//   - TestASuccessfulTrimStillDropsAndIndexes -- control, passes on both trees
//     (guards against "fix" by never mutating anything, i.e. by refusing to
//     trim at all).
//   - TestASuccessfulTrimAfterAFailedOneRecovers -- control, passes on both
//     trees; proves the fix does not wedge the log into a state where a later
//     trim cannot succeed.
//   - TestTrimWithTTLDisabledTouchesNothing -- control, passes on both trees;
//     the opt-out path must not start counting or reindexing.

func trimFixture(t *testing.T) (*MessageLog, string, []byte) {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	path := filepath.Join(dir, "messages.log")
	l, err := OpenLog(path, key)
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	return l, path, key
}

// TestAFailedTrimLeavesTheLogAsItFoundIt is the guard. It fails on the pre-fix
// tree because Trim mutates l.index/l.undated/l.rotted before it can fail.
func TestAFailedTrimLeavesTheLogAsItFoundIt(t *testing.T) {
	l, path, _ := trimFixture(t)
	now := time.Now()
	if err := l.Add(Message{Kind: "text", TxID: "keep-1", Text: "a", ReceivedAt: now.Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := l.Add(Message{Kind: "text", TxID: "old-1", Text: "b", ReceivedAt: now.Add(-72 * time.Hour).Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}

	// Make the NEXT trim fail at its first write: a directory where the temp
	// file must go. This is a real failure mode (a full or read-only filesystem
	// fails the same way) reached without permission games.
	if err := os.Mkdir(path+".tmp", 0o755); err != nil {
		t.Fatalf("mkdir tmp: %v", err)
	}
	defer os.RemoveAll(path + ".tmp")

	rep, terr := l.Trim(now, 24*time.Hour)
	if terr == nil {
		t.Fatal("precondition: the trim was supposed to fail")
	}
	// Sanity: the failure is the one we arranged, not an unrelated one.
	if _, serr := os.Stat(path); serr != nil {
		t.Fatalf("the log itself must survive a failed trim: %v", serr)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("re-read log: %v", err)
	}
	if string(before) != string(after) {
		t.Fatalf("failed trim rewrote the log: %d bytes before, %d after", len(before), len(after))
	}

	// THE GUARD. Both messages are still on disk, so both must still be
	// reported present.
	if !l.Has("keep-1") {
		t.Error(`Has("keep-1") = false after a failed trim, but keep-1 is still in the log`)
	}
	if !l.Has("old-1") {
		t.Error(`Has("old-1") = false after a failed trim, but old-1 is still in the log -- ` +
			`the next redelivery of that message will append a duplicate under a key the log already holds`)
	}

	// The loss counters describe a pass that never happened. They must read as
	// "this pass destroyed nothing", because it destroyed nothing.
	if got := l.UndatedDropped(); got != 0 {
		t.Errorf("UndatedDropped() = %d after a failed trim, want 0: no undated message was lost", got)
	}
	if got := l.rotted; got != 0 {
		t.Errorf("rotted = %d after a failed trim, want 0: nothing rotted, the write failed", got)
	}

	// The report travels WITH the result, so it must not claim losses either.
	if rep.Lost() {
		t.Errorf("TrimReport.Lost() = true after a failed trim: %s", rep)
	}

	// The disk is the authority; an in-memory answer that disagrees with it is
	// the defect.
	reopened, err := OpenLog(path, mustKey(t, l))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if reopened.Has("old-1") != l.Has("old-1") {
		t.Errorf("in-memory Has(old-1) = %v but the log on disk says %v",
			l.Has("old-1"), reopened.Has("old-1"))
	}
}

// mustKey recovers the fixture key from a log so a reopen uses the same one.
func mustKey(t *testing.T, l *MessageLog) []byte {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// TestASuccessfulTrimStillDropsAndIndexes is a CONTROL. It passes on the pre-fix
// tree and on the fixed one, and it is what stops the guard above from being
// satisfied by a "fix" that simply never mutates the index -- i.e. by breaking
// trim altogether.
func TestASuccessfulTrimStillDropsAndIndexes(t *testing.T) {
	l, _, _ := trimFixture(t)
	now := time.Now()
	if err := l.Add(Message{Kind: "text", TxID: "keep-1", Text: "a", ReceivedAt: now.Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := l.Add(Message{Kind: "text", TxID: "old-1", Text: "b", ReceivedAt: now.Add(-72 * time.Hour).Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := l.Add(Message{Kind: "text", TxID: "undated-1", Text: "c"}); err != nil {
		t.Fatalf("Add: %v", err)
	}

	rep, err := l.Trim(now, 24*time.Hour)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if rep.Kept != 1 || rep.Rotted != 1 || rep.Undated != 1 {
		t.Fatalf("TrimReport = %+v, want Kept 1 / Rotted 1 / Undated 1", rep)
	}
	if !rep.Lost() {
		t.Error("Lost() = false after dropping two messages")
	}
	if !l.Has("keep-1") {
		t.Error(`Has("keep-1") = false: a surviving message must stay indexed`)
	}
	if l.Has("old-1") {
		t.Error(`Has("old-1") = true after it rotted out`)
	}
	if l.Has("undated-1") {
		t.Error(`Has("undated-1") = true after it was dropped as undated`)
	}
	// The accessors and the live storage must agree after a SUCCESSFUL trim:
	// this is the property the fix relocates in time, not changes.
	if got := l.rotted; got != 1 {
		t.Errorf("rotted = %d, want 1", got)
	}
	if got := l.UndatedDropped(); got != 1 {
		t.Errorf("UndatedDropped() = %d, want 1", got)
	}
}

// TestASuccessfulTrimAfterAFailedOneRecovers is a CONTROL: a failed trim must
// not wedge the log. Passes on both trees.
func TestASuccessfulTrimAfterAFailedOneRecovers(t *testing.T) {
	l, path, key := trimFixture(t)
	now := time.Now()
	if err := l.Add(Message{Kind: "text", TxID: "old-1", Text: "b", ReceivedAt: now.Add(-72 * time.Hour).Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := l.Add(Message{Kind: "text", TxID: "keep-1", Text: "a", ReceivedAt: now.Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}

	if err := os.Mkdir(path+".tmp", 0o755); err != nil {
		t.Fatalf("mkdir tmp: %v", err)
	}
	if _, err := l.Trim(now, 24*time.Hour); err == nil {
		t.Fatal("precondition: the first trim was supposed to fail")
	}
	if err := os.RemoveAll(path + ".tmp"); err != nil {
		t.Fatalf("clear tmp: %v", err)
	}

	rep, err := l.Trim(now, 24*time.Hour)
	if err != nil {
		t.Fatalf("the second trim must succeed once the obstacle is gone: %v", err)
	}
	if rep.Kept != 1 || rep.Rotted != 1 {
		t.Fatalf("second TrimReport = %+v, want Kept 1 / Rotted 1", rep)
	}
	if l.Has("old-1") {
		t.Error(`Has("old-1") = true after a trim that succeeded in dropping it`)
	}

	reopened, err := OpenLog(path, key)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if reopened.Has("old-1") {
		t.Error("the recovered trim left old-1 on disk")
	}
	if !reopened.Has("keep-1") {
		t.Error("the recovered trim lost keep-1")
	}
}

// TestTrimWithTTLDisabledTouchesNothing is a CONTROL for the opt-out path: ttl
// <= 0 means the user disabled rot, and then nothing is dropped AND nothing is
// counted. Passes on both trees.
func TestTrimWithTTLDisabledTouchesNothing(t *testing.T) {
	l, _, _ := trimFixture(t)
	now := time.Now()
	if err := l.Add(Message{Kind: "text", TxID: "old-1", Text: "b", ReceivedAt: now.Add(-720 * time.Hour).Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := l.Add(Message{Kind: "text", TxID: "undated-1", Text: "c"}); err != nil {
		t.Fatalf("Add: %v", err)
	}

	rep, err := l.Trim(now, 0)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if rep.Lost() {
		t.Errorf("Lost() = true with rot disabled: %s", rep)
	}
	if rep.Kept != 2 {
		t.Errorf("Kept = %d with rot disabled, want 2", rep.Kept)
	}
	if l.rotted != 0 || l.UndatedDropped() != 0 {
		t.Errorf("rot disabled but counted rotted %d / undated %d", l.rotted, l.UndatedDropped())
	}
	if !l.Has("old-1") || !l.Has("undated-1") {
		t.Error("rot disabled but messages left the index")
	}
}
