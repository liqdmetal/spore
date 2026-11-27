package maildb

// The mail store could be written to a size its own loader refuses to read.
//
// READ THE MEASUREMENT, NOT THE INTENT. Driving the real RecordMessage in a
// loop against a temp store at 97b2c13:
//
//	after 2,126 messages   file on disk 614,603 B
//	Open's read cap                        524,288 B   (literal 512<<10)
//	reopen                "maildb: ... bounds: exceeds read limit"
//
// The write that crossed the cap returned NO error. Nothing was reported and
// nothing was lost from disk -- but every message in the file became
// unreachable, and the failure appeared on the NEXT PROCESS START as a mailbox
// the programme refuses to open.
//
// WHY THIS IS ONE DEFECT AND NOT TWO. `Open` enforced bounds.ReadBound(path,
// 512<<10) and `saveLocked` enforced nothing, so the two halves of the same
// save/load pair disagreed about the only number that joins them. The half that
// lost was the reader, which is the expensive direction: a writer that exceeds
// its reader does not fail where the mistake is made, it fails later, once, with
// no context, on a file holding everything.
//
// It is also ROADMAP-PRODUCTION.md bar 4 (data-at-rest): retention is neither
// bounded nor explicit when the bound is invisible and its breach is silent. The
// user's own escape hatch is `spore mail purge -older-than`, and before this fix
// the store could reach the point where that advice could not be acted on,
// because Open would not load the store to purge it.
//
// WHAT THE FIX DOES
// ----------------
//   * ONE constant, StoreCap, read by BOTH Open and saveLocked.
//   * saveLocked refuses BEFORE creating the temp file, so a refusal leaves the
//     previous store byte-identical on disk.
//   * The refusal is ErrStoreFull and its message names the remedy.
//   * RecordMessage rolls every in-memory effect back on a refused save, so the
//     process cannot describe a message no store holds.
//
// HOW THE ARMS ARE SPLIT
// ----------------------
//
//	TestGuards        fail on 97b2c13 BY VALUE through a tolerant reader: the
//	                  pre-fix code returns NO error where these demand one.
//	TestCounterArms   must stay GREEN on BOTH trees: a store that fits is
//	                  written normally, the file never exceeds the cap, a
//	                  refusal does not damage the previous store, and the store
//	                  is usable again after a purge.
//	TestPrefixCensus  the structural control: the pinned pre-fix source is
//	                  fetched and shown to contain NO cap on the write side
//	                  while still carrying the literal on the read side.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// PREFIX_SHA is the last commit BEFORE this fix, pinned rather than read as
// HEAD: committing the fix moves HEAD onto the fixed tree, which would leave the
// control nothing to look at.
const PREFIX_SHA = "97b2c13b900bcd944882decab4bf63dcadd57bec"

// bodyOf returns a fixed-size plaintext so the store grows at a known rate.
func bodyOf(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a' + byte(i%26)
	}
	return b
}

// fillUntilFull records messages until the store refuses one, and returns the
// refusal plus how many were accepted. Bounded so a regression that never
// refuses fails the test instead of hanging it.
func fillUntilFull(t *testing.T, db *MailDB, path string) (int, error, time.Time) {
	t.Helper()
	now := time.Now()
	for i := 0; i < 8000; i++ {
		err := db.RecordMessage("sess-01", "peer-abc",
			fmt.Sprintf("txid-%040d", i), now, bodyOf(120))
		if err != nil {
			return i, err, now
		}
	}
	t.Fatalf("recorded 8000 messages without a refusal; store grew past %d B "+
		"(file: see %s)", StoreCap, path)
	return 0, nil, now
}

func storeSHA(t *testing.T, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return sha256.Sum256(b)
}

// ---------------------------------------------------------------------------
// THE GUARDS.
// ---------------------------------------------------------------------------

// TestStoreRefusesToGrowPastItsOwnReadCap is THE GUARD.
//
// Fails on 97b2c13 by VALUE: the pre-fix RecordMessage returns nil for the write
// that crosses the cap, so the arm below sees no refusal to assert on and the
// store it then tries to reopen cannot be opened at all.
func TestStoreRefusesToGrowPastItsOwnReadCap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.json")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open fresh: %v", err)
	}

	accepted, refusal, _ := fillUntilFull(t, db, path)

	if !errors.Is(refusal, ErrStoreFull) {
		t.Fatalf("the write that crossed the read cap returned %v, not "+
			"ErrStoreFull; a writer allowed past its own reader's limit fails "+
			"later, as a store nobody can open", refusal)
	}
	if accepted == 0 {
		t.Fatal("refused the very first message; the cap is not the subject")
	}

	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat store: %v", err)
	}
	if st.Size() > StoreCap {
		t.Fatalf("store on disk is %d B, over StoreCap %d; the refusal came "+
			"too late to bound the file", st.Size(), StoreCap)
	}

	// THE POINT OF THE WHOLE FIX: the store must still open.
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("the store the fix just refused to grow cannot be reopened: "+
			"%v -- this is the pre-fix failure with extra steps", err)
	}
	if got := len(reopened.Messages()); got != accepted {
		t.Fatalf("after reopen the store holds %d messages but %d were "+
			"accepted; a settled store must round-trip", got, accepted)
	}
}

// TestARefusedSaveLeavesTheViewAndTheDiskAgreeing guards the rollback.
//
// The append mutates four things before the save is attempted. Leaving them
// mutated after a refusal makes the process describe a message no store holds:
// `mail search` would return a txid `mail list` on the same store could not
// find, and the next save of an unrelated contact would persist it.
func TestARefusedSaveLeavesTheViewAndTheDiskAgreeing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.json")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open fresh: %v", err)
	}
	accepted, refusal, _ := fillUntilFull(t, db, path)
	if !errors.Is(refusal, ErrStoreFull) {
		t.Fatalf("no refusal to test the rollback of: %v", refusal)
	}

	// The refused message must not be visible in either in-memory surface.
	// The search term is taken from the fixture body ACTUALLY written, not
	// guessed: `bodyOf` cycles "abcdefghijklmnopqrstuvwxyz", and this arm first
	// asserted on "aaaa" -- a string that occurs nowhere in it, so the arm was
	// checking a query that matches nothing on BOTH trees and would have passed
	// whether or not the rollback worked. That is the vacuous-arm defect this
	// file is supposed to catch, committed by this file.
	term := "abcdefgh"
	refusedTx := fmt.Sprintf("txid-%040d", accepted)
	for _, mm := range db.Messages() {
		if mm.TxID == refusedTx {
			t.Fatalf("the refused message %s is still listed by Messages(); "+
				"the process describes a message no store holds", refusedTx)
		}
	}
	// The control for the term itself: accepted mail MUST be found by it, or a
	// later "not found" for the refused txid proves nothing.
	hits := db.SearchSimple(term)
	if len(hits) == 0 {
		t.Fatalf("search for %q found no accepted mail at all, so its silence "+
			"about the refused message would be vacuous", term)
	}
	for _, mm := range hits {
		if mm.TxID == refusedTx {
			t.Fatalf("the refused message %s is still returned by search", refusedTx)
		}
	}

	// And it must not be in the persisted view either: reopening shows exactly
	// what the in-memory view shows.
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen after refusal: %v", err)
	}
	if got, want := len(reopened.Messages()), len(db.Messages()); got != want {
		t.Fatalf("memory holds %d messages, disk holds %d; a refused save left "+
			"the two views disagreeing", want, got)
	}
}

// ---------------------------------------------------------------------------
// COUNTER-ARMS: must stay GREEN on BOTH trees.
// ---------------------------------------------------------------------------

// TestASmallStoreIsWrittenNormally is the control that the bound did not eat the
// feature: an ordinary mailbox still records and reloads.
func TestASmallStoreIsWrittenNormally(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.json")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open fresh: %v", err)
	}
	now := time.Now()
	for i := 0; i < 5; i++ {
		if err := db.RecordMessage("sess-01", "peer-abc",
			fmt.Sprintf("txid-%040d", i), now, []byte("hello there")); err != nil {
			t.Fatalf("RecordMessage %d: %v", i, err)
		}
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got := len(reopened.Messages()); got != 5 {
		t.Fatalf("reopened with %d messages, want 5", got)
	}
}

// TestARefusalDoesNotDamageThePreviousStore pins the write-nothing property.
func TestARefusalDoesNotDamageThePreviousStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.json")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open fresh: %v", err)
	}

	// Fill to just under the cap, snapshot the bytes, then force the refusal.
	now := time.Now()
	for i := 0; i < 8000; i++ {
		if err := db.RecordMessage("sess-01", "peer-abc",
			fmt.Sprintf("txid-%040d", i), now, bodyOf(120)); err != nil {
			break
		}
	}
	before := storeSHA(t, path)

	// One more must refuse, and the file must be byte-identical afterwards.
	if err := db.RecordMessage("sess-01", "peer-abc",
		"txid-refused-0000000000000000000000000000", now, bodyOf(120)); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("expected ErrStoreFull, got %v", err)
	}
	after := storeSHA(t, path)
	if before != after {
		t.Fatal("a refused save rewrote the store; a refusal must leave the " +
			"previous file byte-identical, not attempt-then-abandon")
	}
}

// TestTheStoreIsUsableAgainAfterAPurge pins the escape hatch the refusal names.
func TestTheStoreIsUsableAgainAfterAPurge(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.json")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open fresh: %v", err)
	}
	now := time.Now()
	for i := 0; i < 8000; i++ {
		if err := db.RecordMessage("sess-01", "peer-abc",
			fmt.Sprintf("txid-%040d", i), now, bodyOf(120)); err != nil {
			break
		}
	}
	if _, err := db.Purge(now.Add(time.Hour)); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if err := db.RecordMessage("sess-01", "peer-abc",
		"txid-after-purge-000000000000000000000000", now, []byte("fits again")); err != nil {
		t.Fatalf("a purge did not make room, so the refusal's own advice is "+
			"unfollowable: %v", err)
	}
	if _, err := Open(path); err != nil {
		t.Fatalf("store unopenable after purge+record: %v", err)
	}
}

// ---------------------------------------------------------------------------
// NEGATIVE CONTROL: the pinned pre-fix source.
// ---------------------------------------------------------------------------

// TestPrefixCensusTheWriterHadNoBoundWhileTheReaderDid is the structural control.
//
// It fetches maildb.go at PREFIX_SHA and asserts the shape of the defect: the
// read side carried a literal bound and the write side carried none. Then it
// asserts the same file in this tree carries the shared constant in both places.
// The arm fails if the pin already holds the fix, so it bounds something.
func TestPrefixCensusTheWriterHadNoBoundWhileTheReaderDid(t *testing.T) {
	out, err := exec.Command("git", "-C", "..", "-C", "..",
		"show", PREFIX_SHA+":internal/maildb/maildb.go").Output()
	if err != nil {
		t.Skipf("cannot read the pinned pre-fix source (%v); this control needs "+
			"the git object, not a substitute", err)
	}
	pre := string(out)

	if strings.Contains(pre, "StoreCap") {
		t.Fatalf("PREFIX_SHA %s already carries StoreCap, so it is not the "+
			"pre-fix tree and this control bounds nothing", PREFIX_SHA[:12])
	}
	if !strings.Contains(pre, "512<<10") && !strings.Contains(pre, "512 << 10") {
		t.Fatalf("the pre-fix source does not carry the 512 KiB read cap either; "+
			"the disagreement between the two sides is not what this records:\n%s",
			pre)
	}

	// The write side: saveLocked marshals and writes with no size test at all.
	if i := strings.Index(pre, "func (m *MailDB) saveLocked() error {"); i < 0 {
		t.Fatal("saveLocked is absent from the pre-fix source")
	} else {
		body := pre[i:]
		if end := strings.Index(body, "\nfunc "); end > 0 {
			body = body[:end]
		}
		if strings.Contains(body, "len(raw)") {
			t.Fatalf("the pre-fix saveLocked already tests the marshalled size; "+
				"there was no unbounded writer to fix:\n%s", body)
		}
	}

	// This tree: both sides read one constant.
	now, err := os.ReadFile("maildb.go")
	if err != nil {
		t.Fatalf("read this tree's maildb.go: %v", err)
	}
	cur := string(now)
	if !strings.Contains(cur, "const StoreCap = 512 << 10") &&
		!strings.Contains(cur, "const StoreCap = 512<<10") {
		t.Fatal("this tree does not declare StoreCap; the bound is not shared")
	}
	if !strings.Contains(cur, "len(raw) > StoreCap") {
		t.Fatal("this tree's saveLocked does not refuse past StoreCap; the " +
			"writer is still allowed past its reader")
	}
	if strings.Count(cur, "StoreCap") < 3 {
		t.Fatalf("StoreCap is declared but not read by both sides (found %d "+
			"references); a constant at one site is the defect this fixes",
			strings.Count(cur, "StoreCap"))
	}
}
