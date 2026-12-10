package receipts

// Roadmap P0-5 retention. The money ledger is the last disk artifact in Spore
// that grows without a user-controlled bound, and it records message metadata:
// session, peer, txid, invoice id, amounts, free-text note.
//
// The defect this pins is measured at blob b3a7263e (the pre-fix receipts.go):
// exactly two exported functions, Append and List, and ONE grep hit for the whole
// retention vocabulary which is strings.TrimSpace. -receipts defaults to
// "receipts.json" on every surface that writes it, so the file grows forever.
//
// Every arm below runs against a REAL temp ledger written by the REAL Append, not
// a hand-rolled fixture, because a fixture I write myself can only prove my own
// fixture is what I think it is.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// gitOut runs one git command against this repo and returns stdout.
func gitOut(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return string(out)
}

func mustAppend(t *testing.T, path string, rs ...Record) {
	t.Helper()
	for _, r := range rs {
		if err := Append(path, r); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
}

// ---------------------------------------------------------------- the fix

func TestPruneDropsOnlyRecordsOlderThanTheCutoff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.json")
	now := time.Now()
	mustAppend(t, path,
		Record{At: now.Add(-100 * time.Hour).Unix(), Session: "s", Kind: "invoice", Asset: "dero", Atomic: 1, TxID: "old1"},
		Record{At: now.Add(-80 * time.Hour).Unix(), Session: "s", Kind: "payment", Asset: "dero", Atomic: 2, TxID: "old2"},
		Record{At: now.Add(-1 * time.Hour).Unix(), Session: "s", Kind: "payment", Asset: "dero", Atomic: 3, TxID: "new1"},
	)

	res, err := Prune(path, now.Add(-72*time.Hour))
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if !res.Existed {
		t.Fatal("Existed=false on a ledger that was just written")
	}
	if res.Removed != 2 {
		t.Fatalf("Removed: want 2, got %d", res.Removed)
	}
	if res.Kept != 1 {
		t.Fatalf("Kept: want 1, got %d", res.Kept)
	}
	if !res.Rewritten {
		t.Fatal("Rewritten=false although 2 records were dropped")
	}

	left, err := List(path, "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(left) != 1 || left[0].TxID != "new1" {
		t.Fatalf("surviving records: want [new1], got %+v", left)
	}
}

// A boundary record is KEPT: strict less-than, the same rule maildb.Purge uses.
// If the two surfaces ever disagree about the boundary, one of them silently
// deletes a record the other promises to keep.
func TestARecordExactlyAtTheCutoffIsKeptNotDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.json")
	cutoff := time.Unix(1_700_000_000, 0)
	mustAppend(t, path,
		Record{At: cutoff.Unix(), TxID: "exactly-at"},
		Record{At: cutoff.Unix() - 1, TxID: "one-second-old"},
	)

	res, err := Prune(path, cutoff)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if res.Removed != 1 {
		t.Fatalf("Removed: want 1 (only the strictly older one), got %d", res.Removed)
	}
	left, _ := List(path, "")
	if len(left) != 1 || left[0].TxID != "exactly-at" {
		t.Fatalf("boundary record was not kept: %+v", left)
	}
}

// A prune that removes nothing must leave the file BYTE-IDENTICAL, including its
// mtime. Rewriting a ledger every time maintenance runs is itself a way to lose
// data: a crash mid-rewrite on an append-only file is the worst outcome.
func TestAPruneThatRemovesNothingLeavesTheLedgerByteIdentical(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.json")
	now := time.Now()
	mustAppend(t, path,
		Record{At: now.Add(-1 * time.Hour).Unix(), TxID: "new1"},
		Record{At: now.Add(-2 * time.Hour).Unix(), TxID: "new2"},
	)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	res, err := Prune(path, now.Add(-720*time.Hour))
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if res.Removed != 0 || res.Kept != 2 {
		t.Fatalf("want removed=0 kept=2, got removed=%d kept=%d", res.Removed, res.Kept)
	}
	if res.Rewritten {
		t.Fatal("Rewritten=true although nothing was dropped")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("ledger bytes changed on a no-op prune:\nbefore %q\nafter  %q", before, after)
	}
	info2, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(info2.ModTime()) {
		t.Fatalf("mtime moved on a no-op prune: %v -> %v", info.ModTime(), info2.ModTime())
	}
}

// A missing ledger is a WRONG PATH, not a tidy one. It must not be confused with
// an empty ledger: Append creates the file lazily, so a mistyped -receipts path
// looks exactly like a ledger with nothing worth removing, and the user walks
// away believing retention is bounded when nothing was ever bounded.
func TestAMissingLedgerIsNotAnEmptyOne(t *testing.T) {
	dir := t.TempDir()

	missing := filepath.Join(dir, "never-written.json")
	res, err := Prune(missing, time.Now())
	if err != nil {
		t.Fatalf("Prune on a missing ledger must not error: %v", err)
	}
	if res.Existed {
		t.Fatal("Existed=true for a ledger that was never written")
	}
	if res.Removed != 0 || res.Kept != 0 || res.Unparseable != 0 {
		t.Fatalf("missing ledger reported counts: %+v", res)
	}
	if res.Rewritten {
		t.Fatal("Rewritten=true for a missing ledger")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("Prune CREATED the missing ledger; it must only ever rewrite an existing one")
	}

	// The other population, measured the same way: an existing but empty file.
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res2, err := Prune(empty, time.Now())
	if err != nil {
		t.Fatalf("Prune on an empty ledger: %v", err)
	}
	if !res2.Existed {
		t.Fatal("Existed=false for a ledger file that is present")
	}
	if res2.Removed != 0 || res2.Kept != 0 {
		t.Fatalf("empty ledger reported records: %+v", res2)
	}
	// The distinction the whole arm exists for.
	if res.Existed == res2.Existed {
		t.Fatal("a missing ledger and an empty one are indistinguishable")
	}
}

// A malformed line belongs to NEITHER population: it is not a record List can
// hand back, and nothing about it was aged out. Counting it as removed would
// report work the prune did not do; dropping it silently would hide bytes it
// could not account for. This is the arm that makes the counts honest.
func TestUnparseableLinesAreCountedAsNeitherKeptNorRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.json")
	now := time.Now()
	mustAppend(t, path,
		Record{At: now.Add(-100 * time.Hour).Unix(), TxID: "old"},
		Record{At: now.Unix(), TxID: "new"},
	)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("not-json-at-all\n{truncated\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	res, err := Prune(path, now.Add(-72*time.Hour))
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if res.Removed != 1 {
		t.Fatalf("Removed: want 1, got %d", res.Removed)
	}
	if res.Kept != 1 {
		t.Fatalf("Kept: want 1, got %d", res.Kept)
	}
	if res.Unparseable != 2 {
		t.Fatalf("Unparseable: want 2, got %d", res.Unparseable)
	}
	// Removed+Kept must NOT equal the line count: that gap is the whole point.
	if res.Removed+res.Kept == 4 {
		t.Fatal("the unparseable lines were folded into a record population")
	}
	// List and Prune must agree about what a record is.
	left, _ := List(path, "")
	if len(left) != res.Kept {
		t.Fatalf("List returns %d records but Prune kept %d", len(left), res.Kept)
	}
}

// The prune must not churn the mode, and the atomic rewrite must not leave its
// temp file behind in the user's directory.
func TestPruneKeepsTheLedgerPrivateAndLeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "receipts.json")
	now := time.Now()
	mustAppend(t, path,
		Record{At: now.Add(-100 * time.Hour).Unix(), TxID: "old"},
		Record{At: now.Unix(), TxID: "new"},
	)
	if _, err := Prune(path, now.Add(-72*time.Hour)); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// File perms: 0600 on POSIX; Windows reports 0666 regardless of the mode we
	// pass to Chmod, so accept either exactly as internal/maildb and
	// internal/nostr already do. The property that matters is that the rewrite
	// did not WIDEN it beyond what Append creates.
	if perm := info.Mode().Perm(); perm != 0o600 && perm != 0o666 {
		t.Fatalf("ledger mode after prune: want 0600 (or Windows 0666), got %04o", perm)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("prune left extra files behind: %v", names)
	}
}

// ------------------------------------------------ by-value pre-fix control

// Control by value: the pre-fix package could not prune at all. Read from git,
// not from a transcription, and assert the FULL-LENGTH blob so a moved sha cannot
// silently skip the arm.
func TestThePreFixLedgerHadNoRetentionAtAll(t *testing.T) {
	const preFixBlob = "b3a7263ed4cecd14e4ca84dc1f0a79c3bb07da00"

	// The blob is addressed by the FULL-LENGTH sha of the pre-fix file, so a
	// rewrite of that file cannot silently turn this control into a check on the
	// fixed tree. Assert the object resolves, then read it.
	if got := strings.TrimSpace(gitOut(t, "rev-parse", "HEAD:internal/receipts/receipts.go")); got != preFixBlob {
		t.Fatalf("pre-fix blob moved: want %s, got %s -- re-derive the control, do not skip it", preFixBlob, got)
	}
	src := gitOut(t, "cat-file", "blob", preFixBlob)
	if len(src) == 0 {
		t.Fatal("read the pre-fix blob as EMPTY: a tool reporting 0 is a broken tool, not empty data")
	}

	// The retention vocabulary is absent, and the one hit is TrimSpace.
	for _, word := range []string{"func Prune", "PruneResult", "Removed", "Unparseable", "Rewritten", "older than"} {
		if strings.Contains(src, word) {
			t.Fatalf("pre-fix blob already contained %q; this control proves nothing", word)
		}
	}
	if !strings.Contains(src, "strings.TrimSpace") {
		t.Fatal("pre-fix blob lacks the TrimSpace hit the measurement named")
	}
	// Exactly two exported functions, the measured shape.
	if n := strings.Count(src, "\nfunc "); n != 2 {
		t.Fatalf("pre-fix blob has %d functions, want the measured 2", n)
	}
}
