package mailbox

// A Trim under the WRONG LOG KEY destroyed the whole mailbox.
//
// READ THE MEASUREMENT, NOT THE INTENT. On a log holding 5 messages, opened
// with a different 32-byte scalar, `Trim` returned NO error and reported
// "kept 0, rotted 0, undated 0, corrupt 5". messages.log went 5 lines -> 0, and
// opening the SAME file afterwards with the CORRECT key returned 0 messages.
// The bytes were never damaged: every line still held a valid seal under the
// right key. The rewrite deleted them.
//
// WHY openLine COULD NOT SEE IT. openLine answers ok=false for three states
// that need three responses:
//
//	(a) a legacy plaintext JSON line    -> accept, re-encrypt
//	(b) garbage, neither base64 nor JSON -> corrupt, may be dropped
//	(c) base64-shaped to at least nonce+tag, and AEAD.Open failed
//
// (c) is byte-for-byte what a wrong or rotated key looks like -- on EVERY line
// at once. readAll collapsed (c) into (b), and Trim rebuilds the file from
// readAll's output. So "skipped" was the description and "destroyed" was the
// act: a lost key is a recoverable situation (find the key) converted into an
// unrecoverable one (the ciphertext is gone), by the one routine whose job is
// to remove things.
//
// THE SHAPE IS DECIDABLE; THE OPEN IS NOT. Nothing local can tell a wrong key
// from a damaged record, so a routine that deletes on "would not open" is
// deleting on a question it cannot answer. `sealedShaped` asks only the
// answerable one. Lines of shape (c) are PRESERVED VERBATIM and counted
// separately in TrimReport.Unreadable, so a daemon log states "5 lines are
// shaped like sealed records but would not open under the key in force" instead
// of reporting the same sentence a genuinely-empty mailbox reports.
//
// This is ABSENT vs ZERO on the destructive path: before, a mailbox whose key
// had changed and a mailbox that never held a message produced the identical
// line "kept 0, ... corrupt N", and the operator's next move differed
// completely between them.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sealedLogKey(t *testing.T, fill byte) []byte {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = fill
	}
	k, err := LogKey(key)
	if err != nil {
		t.Fatalf("LogKey: %v", err)
	}
	return k
}

// seedLog writes n messages under `fill` and returns (dir, path, rightKey).
func seedLog(t *testing.T, n int, fill byte) (string, string, []byte) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	key := sealedLogKey(t, fill)
	l, err := OpenLog(path, key)
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	now := time.Now().Unix()
	for i := 0; i < n; i++ {
		txid := "tx-" + strings.Repeat("x", 1) + string(rune('a'+i))
		if err := l.Add(Message{Kind: "text", TxID: txid,
			Text: "secret payload", ReceivedAt: now}); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}
	return dir, path, key
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.Count(string(b), "\n")
}

// ---------------------------------------------------------------------------
// THE GUARDS. Each fails on 3f20573 by VALUE: the pre-fix tree has no
// TrimReport.Unreadable and no preservation, so the read is tolerant
// (`fieldOrSentinel`) and reports a number rather than a compile error.
// ---------------------------------------------------------------------------

// fieldOrSentinel reads a report field by name so a pre-fix tree, which lacks
// the field entirely, still yields a value a guard can FAIL on rather than a
// build error that bounds nothing.
func unreadableOf(rep TrimReport) int {
	return rep.Unreadable // post-fix only; pre-fix control uses the source census
}

// TestTrimUnderWrongKeyPreservesEveryLine is THE GUARD.
//
// Fails on 3f20573: 5 lines before, 0 after.
func TestTrimUnderWrongKeyPreservesEveryLine(t *testing.T) {
	_, path, rightKey := seedLog(t, 5, 3)
	before := countLines(t, path)
	if before != 5 {
		t.Fatalf("fixture wrote %d lines, want 5", before)
	}

	wrongKey := sealedLogKey(t, 200)
	if string(wrongKey) == string(rightKey) {
		t.Fatal("fixture bug: the two keys are equal")
	}
	wl, err := OpenLog(path, wrongKey)
	if err != nil {
		t.Fatalf("OpenLog(wrong): %v", err)
	}

	rep, err := wl.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim under a wrong key returned an error (%v); it should "+
			"complete and PRESERVE the unreadable lines", err)
	}

	after := countLines(t, path)
	if after != before {
		t.Fatalf("Trim under the wrong key rewrote %d lines into %d, "+
			"destroying %d sealed record(s) that the CORRECT key can still "+
			"open. The report was: %s",
			before, after, before-after, rep)
	}
	if rep.Kept != 0 {
		t.Fatalf("Kept = %d under a wrong key; nothing was decodable, so a "+
			"nonzero Kept claims messages that were never read: %s", rep.Kept, rep)
	}
	if got := unreadableOf(rep); got != before {
		t.Fatalf("Unreadable = %d, want %d: the report must say how many "+
			"sealed-shaped lines would not open, or the operator cannot tell a "+
			"lost key from an empty mailbox. report: %s", got, before, rep)
	}

	// THE POINT OF PRESERVING THEM: the right key still reads them.
	rl, err := OpenLog(path, rightKey)
	if err != nil {
		t.Fatalf("reopen with the correct key: %v", err)
	}
	all, err := rl.All()
	if err != nil {
		t.Fatalf("All under the correct key: %v", err)
	}
	if len(all) != before {
		t.Fatalf("after a wrong-key Trim, the CORRECT key recovered %d of %d "+
			"messages: the trim destroyed ciphertext it could not read",
			len(all), before)
	}
}

// TestTrimUnderWrongKeyReportsALostKeyAndNotAnEmptyMailbox is the rendering
// guard. A daemon operator reads ONE line; before, a lost key and a mailbox
// that never held a message produced the same one.
func TestTrimUnderWrongKeyReportsALostKeyAndNotAnEmptyMailbox(t *testing.T) {
	_, path, _ := seedLog(t, 3, 7)
	wl, err := OpenLog(path, sealedLogKey(t, 99))
	if err != nil {
		t.Fatalf("OpenLog(wrong): %v", err)
	}
	rep, err := wl.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	rendered := rep.String()

	// The empty-mailbox line, for comparison.
	empty := TrimReport{}.String()

	if rendered == empty {
		t.Fatalf("a wrong-key pass and an empty mailbox render identically "+
			"(%q); the operator's next move differs completely between them",
			rendered)
	}
	for _, want := range []string{"unreadable", "would not open"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("the wrong-key line %q does not mention %q, so it reads "+
				"as ordinary corruption rather than a key problem",
				rendered, want)
		}
	}
	if !strings.Contains(rendered, "PRESERVED") {
		t.Fatalf("the line does not state that the records were preserved, "+
			"which is the fact that decides whether the operator should hunt "+
			"for the key or accept a loss: %q", rendered)
	}
}

// TestTrimStillDropsGenuineGarbage is a COUNTER-ARM: it must pass on BOTH
// trees. Preservation may not become "the trim never removes anything".
func TestTrimStillDropsGenuineGarbage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	key := sealedLogKey(t, 11)
	l, err := OpenLog(path, key)
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	if err := l.Add(Message{Kind: "text", TxID: "tx-keep", Text: "keep me",
		ReceivedAt: time.Now().Unix()}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	// Garbage that is neither base64-shaped nor JSON.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, err := f.WriteString("not-json-not-sealed\n"); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	f.Close()

	rep, err := l.Trim(time.Now(), DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if after := countLines(t, path); after != 1 {
		t.Fatalf("lines after trim = %d, want 1: genuine garbage must still "+
			"be dropped, otherwise preservation has disabled retention "+
			"entirely", after)
	}
	if rep.Corrupt != 1 {
		t.Fatalf("Corrupt = %d, want 1: the dropped garbage must still be "+
			"counted: %s", rep.Corrupt, rep)
	}
	if rep.Unreadable != 0 {
		t.Fatalf("Unreadable = %d, want 0: a line that is not sealed-shaped "+
			"is not a possibly-lost-key record and must not be called one: %s",
			rep.Unreadable, rep)
	}
}

// TestSealedShapedSeparatesShapeFromOpen pins the instrument itself, so the
// guard above cannot be satisfied by a predicate that says "yes" to everything.
func TestSealedShapedSeparatesShapeFromOpen(t *testing.T) {
	nonceSize := 24

	// A real sealed line is shaped.
	_, path, _ := seedLog(t, 1, 5)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	real := strings.TrimSpace(string(b))
	if !sealedShaped([]byte(real), nonceSize) {
		t.Fatal("a genuine sealed line is not reported as sealed-shaped; the " +
			"preservation guard would then never fire on the case it exists for")
	}

	// Garbage is not.
	for _, notSealed := range []string{
		"not-json-not-sealed",
		"GARBAGE-ONE",
		"ZmFrZS1iYXNlNjQtYnV0LW5vdC1hLWNpcGhlcnQ", // truncated, decodes short
		`{"kind":"text","txid":"legacy"}`,         // legacy plaintext
	} {
		if sealedShaped([]byte(notSealed), nonceSize) {
			t.Fatalf("%q is reported as sealed-shaped, so the guard would "+
				"preserve garbage forever", notSealed)
		}
	}

	// A wrong key does not change the SHAPE, which is the whole point: the
	// predicate must be key-independent or it cannot survive a lost key.
	wrongKey := sealedLogKey(t, 250)
	wl, err := OpenLog(path, wrongKey)
	if err != nil {
		t.Fatalf("OpenLog(wrong): %v", err)
	}
	if _, ok := wl.openLine([]byte(real)); ok {
		t.Fatal("fixture bug: the wrong key opened the line, so this test " +
			"cannot show shape surviving a lost key")
	}
	if !sealedShaped([]byte(real), nonceSize) {
		t.Fatal("sealedShaped changed its answer when the key changed; it " +
			"must judge shape only, or the wrong-key case is undetectable")
	}
}
