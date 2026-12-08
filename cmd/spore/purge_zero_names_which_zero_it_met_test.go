package main

// A purge that removes nothing must say WHICH nothing it met.
//
// MEASURED 2026-12-22 against cmd/spore/mailcmd.go blob 42ac264c, driving the
// real CLI on four store states that have four different next actions:
//
//	1. store path never created (nonexistent parent)
//	2. store exists, holds a contact, 0 messages
//	3. store exists, empty
//	4. store holds 3 messages, ALL newer than the cutoff
//
// Every one of them printed the identical line, byte for byte:
//
//	purged 0 message(s) older than 720h0m0s
//
// ONE sha256 across all four renderings (65e9be4e...). The populations are not
// interchangeable, so one sentence cannot serve them:
//
//	absent path       a wrong -db. `maildb.Open` MkdirAlls the parent, so the
//	                  operator is left holding an empty directory where a store
//	                  should be -- and a zero here reads as "already tidy" when
//	                  nothing has ever been written there. Retained data is NOT
//	                  bounded by this run.
//	no messages       there was never anything to bound, and the run says
//	                  nothing at all about the cutoff the user passed.
//	all newer         the cutoff is too recent. The retained data is exactly
//	                  what the user asked to keep; the store was not even
//	                  rewritten (verified byte-identical on disk).
//	removed > 0       the only one of the four that measures this run's work.
//
// This is the same defect `sayEmptyRead` already closes for the read
// subcommands in this file's package: in that case a never-created store and an
// existing empty one rendered byte-identically for `threads` and `search`, and
// the fix states the store's own shape rather than deriving the reason from the
// row count. Purge was left behind, and purge is the subcommand whose zero is
// most likely to be read as a clean bill of health.
//
// WHY THE ARMS MEASURE THE RENDERING AND NOT A HELPER'S RETURN. The defect IS
// the printed sentence; a helper that returns a correct enum while the printf
// still collapses the value would pass a unit test and ship the bug. Every arm
// below drives msgMail through captureStdout, so the string asserted on is the
// string an operator reads.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/maildb"
)

// preFixMailCmdSHA is cmd/spore/mailcmd.go as committed immediately before this
// fix, addressed as a BLOB (a blob has no tree, so `git show <sha>:<path>` does
// not apply to it).
const preFixMailCmdSHA = "42ac264c06be4a4b7715909cc48292b604aea6a2"

// The sentence the pre-fix binary printed for all four populations. The control
// asserts the pinned blob still contains the format that produces it, so the pin
// cannot silently drift onto a fixed blob and keep "passing".
const preFixCollapsedSentence = `"purged %d message(s) older than %s\n"`

// The guard the overlay control selects.
const purgeZeroGuardName = "TestAPurgeThatRemovesNothingSaysWhichNothingItMet"

// drivePurgeMail drives the real `spore msg mail -db PATH purge -older-than 720h`
// path and returns what it printed on stdout.
func drivePurgeMail(t *testing.T, dbPath string) string {
	t.Helper()
	return captureStdout(func() {
		msgMail([]string{"-db", dbPath, "purge", "-older-than", "720h"})
	})
}

// writeStore writes a maildb JSON document with the given messages.
func writeStore(t *testing.T, path string, msgs []maildb.MessageMeta, threads map[string]maildb.Thread) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir store dir: %v", err)
	}
	doc := struct {
		Contacts map[string]maildb.Contact `json:"contacts"`
		Threads  map[string]maildb.Thread  `json:"threads"`
		Messages []maildb.MessageMeta      `json:"messages"`
	}{map[string]maildb.Contact{}, threads, msgs}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal store: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write store: %v", err)
	}
}

// fourStoreStates builds the four populations and returns the sentence each one
// rendered. It is the single source of the measurement, used by the guard and
// reproduced by the control against the pinned pre-fix code.
func fourStoreStates(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().Unix()
	out := map[string]string{}

	// 1. never created -- parent does not exist either.
	out["absent"] = drivePurgeMail(t, filepath.Join(dir, "absent", "deep", "store.json"))
	if _, err := os.Stat(filepath.Join(dir, "absent", "deep", "store.json")); !os.IsNotExist(err) {
		t.Fatalf("the absent arm left a store file behind (%v); the arm is measuring the "+
			"wrong population and its sentence would be read as fact", err)
	}

	// 2. exists, holds a contact, no messages.
	contactPath := filepath.Join(dir, "contact", "store.json")
	db, err := maildb.Open(contactPath)
	if err != nil {
		t.Fatalf("open contact store: %v", err)
	}
	if err := db.UpsertContact(maildb.Contact{Address: "SPOREaaa", Nickname: "alice", Added: now}); err != nil {
		t.Fatalf("add contact: %v", err)
	}
	out["contact-only"] = drivePurgeMail(t, contactPath)

	// 3. exists, empty.
	emptyPath := filepath.Join(dir, "empty", "store.json")
	writeStore(t, emptyPath, nil, map[string]maildb.Thread{})
	out["empty"] = drivePurgeMail(t, emptyPath)

	// 4. holds three messages, every one NEWER than a 720h cutoff.
	livePath := filepath.Join(dir, "live", "store.json")
	var msgs []maildb.MessageMeta
	for i := 1; i <= 3; i++ {
		msgs = append(msgs, maildb.MessageMeta{
			TxID: "tx0" + string(rune('0'+i)), SessionID: "s1", Peer: "SPOREaaa",
			At: now - int64(60*i), Snippet: "hello",
		})
	}
	writeStore(t, livePath, msgs, map[string]maildb.Thread{
		"s1": {SessionID: "s1", Peer: "SPOREaaa", Count: 3, LastAt: now - 60},
	})
	before, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatalf("read live store before purge: %v", err)
	}
	out["all-newer"] = drivePurgeMail(t, livePath)
	after, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatalf("read live store after purge: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("the all-newer arm's store was REWRITTEN by a purge that removed nothing; "+
			"the arm is measuring a different population:\n before %s\n after  %s",
			string(before), string(after))
	}

	return out
}

// TestAPurgeThatRemovesNothingSaysWhichNothingItMet is the guard.
func TestAPurgeThatRemovesNothingSaysWhichNothingItMet(t *testing.T) {
	got := fourStoreStates(t)

	// THE CORE ARM: four populations, four renderings. This is the exact
	// measurement the pre-fix binary failed -- it produced ONE.
	seen := map[string]string{}
	for name, sentence := range got {
		sum := sha256.Sum256([]byte(sentence))
		digest := hex.EncodeToString(sum[:])
		if prev, clash := seen[digest]; clash {
			t.Fatalf("the %s and %s purges render BYTE-IDENTICALLY (%s):\n%s\n"+
				"these are different populations with different next actions, so one "+
				"sentence cannot serve both", prev, name, digest, sentence)
		}
		seen[digest] = name
	}
	if len(seen) != 4 {
		t.Fatalf("expected 4 distinct renderings across 4 populations, got %d", len(seen))
	}

	// Each rendering must NAME the fact that distinguishes it. Distinctness alone
	// would be satisfied by four arbitrary strings; naming is the point.
	for _, arm := range []struct {
		population string
		mustName   []string
		mustNotSay string
	}{
		{"absent", []string{"NO STORE EXISTS"}, "purged 0 message(s) older than"},
		{"contact-only", []string{"holds no messages"}, "purged 0 message(s) older than"},
		{"empty", []string{"holds no messages"}, "purged 0 message(s) older than"},
		{"all-newer", []string{"NEWER than", "too recent"}, "purged 0 message(s) older than"},
	} {
		sentence := got[arm.population]
		for _, want := range arm.mustName {
			if !strings.Contains(sentence, want) {
				t.Fatalf("the %s purge does not name %q, so a reader cannot tell it from "+
					"the other zeroes:\n%s", arm.population, want, sentence)
			}
		}
		if strings.Contains(sentence, arm.mustNotSay) {
			t.Fatalf("the %s purge still prints the collapsed pre-fix sentence (%q):\n%s",
				arm.population, arm.mustNotSay, sentence)
		}
	}

	// The absent arm must not claim the store was bounded; that is the reading
	// this defect made available.
	if !strings.Contains(got["absent"], "Retained data is NOT bounded") {
		t.Fatalf("the absent-store purge does not say the retention is unbounded, which is "+
			"the whole hazard of reading its zero as a clean bill:\n%s", got["absent"])
	}
	if !strings.Contains(got["all-newer"], "3 message(s)") {
		t.Fatalf("the all-newer purge does not state the population size it declined to "+
			"touch, so 'too recent' is unsupported:\n%s", got["all-newer"])
	}
}

// TestAPurgeThatRemovesSomeStatesBothNumbers is the positive half: the arm that
// is a real measurement must name what it removed AND what it left.
func TestAPurgeThatRemovesSomeStatesBothNumbers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	now := time.Now().Unix()
	msgs := []maildb.MessageMeta{
		{TxID: "txold", SessionID: "s1", Peer: "SPOREaaa", At: now - 40*24*3600, Snippet: "old"},
		{TxID: "txnew", SessionID: "s1", Peer: "SPOREaaa", At: now - 60, Snippet: "new"},
	}
	writeStore(t, path, msgs, map[string]maildb.Thread{
		"s1": {SessionID: "s1", Peer: "SPOREaaa", Count: 2, LastAt: now - 60},
	})

	sentence := drivePurgeMail(t, path)
	if !strings.Contains(sentence, "purged 1 of 1") {
		t.Fatalf("a purge that removes the only eligible message does not say 1 OF 1, so the "+
			"reader cannot tell it from a sweep that removed one of many:\n%s", sentence)
	}
	if !strings.Contains(sentence, "1 message(s) newer than the cutoff remain") {
		t.Fatalf("the purge does not state what it LEFT, so 'purged 1' reads as 'the store is "+
			"now empty':\n%s", sentence)
	}
}

// purgeZeroChildEnv WAS REMOVED, and the reason is the finding.
//
// It guarded an overlay child process from re-entering the guard. But the guard
// read it too, so the overlay subprocess returned from the guard immediately and
// the control saw a PASSING run against the pre-fix blob: "the PRE-FIX purge
// PASSED the guard" over `ok github.com/liqdmetal/spore/cmd/spore 0.013s`.
// MEASURED 2026-12-22. A control that is green because the code under it did not
// run is the same vacuous pass this file exists to prevent.
//
// None is needed: the child is selected by `-run ^<guard>$`, which does not match
// this control's own name, so a guard that spawns no subprocess cannot recurse.
// A future guard that DOES shell out must take the env var itself, and nothing
// else may read it.

// ---------------------------------------------------------------------------
// The negative control: pinned pre-fix source through `go test -overlay`.
//
// It fails BY VALUE -- the pre-fix printf renders one sentence for four
// populations and the guard's own distinctness assertion is what fails -- never
// by absence. A build error, a missing symbol or a skip would all be "the
// control measured nothing", and this tree has recorded that failure mode
// repeatedly.
// ---------------------------------------------------------------------------

// TestControlThePreFixBlobStillCarriesTheCollapsedSentence refuses a pin that is
// not the pre-fix code. If the blob ever carries the fixed format, the control
// below would pass for the wrong reason.
func TestControlThePreFixBlobStillCarriesTheCollapsedSentence(t *testing.T) {
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	blob, err := exec.Command("git", "-C", repo, "cat-file", "blob", preFixMailCmdSHA).Output()
	if err != nil {
		t.Fatalf("the pinned pre-fix blob %s could not be read, so this control measured "+
			"NOTHING (a control failure, not a pass): %v", preFixMailCmdSHA, err)
	}
	source := string(blob)
	if !strings.Contains(source, preFixCollapsedSentence) {
		t.Fatalf("the pinned blob %s does not carry the pre-fix collapsed purge sentence %q, "+
			"so it cannot serve as a control", preFixMailCmdSHA, preFixCollapsedSentence)
	}
	// The other half of the pin: the pre-fix file must NOT already contain the
	// helper this fix adds, or the two blobs are not distinct populations.
	if strings.Contains(source, "func sayPurgeResult(") {
		t.Fatalf("the pinned blob already carries sayPurgeResult, so it is not the PRE-fix "+
			"code and the control would measure the fix against itself")
	}
	// `maildb.ReadState` must be available to the pre-fix file too, or the overlay
	// compile would die of an error instead of measuring a value.
	if !strings.Contains(source, "maildb.Open") {
		t.Fatalf("the pinned blob does not reference maildb.Open, so the overlay would not " +
			"compile against this package at all")
	}
}

// TestControlThePreFixPurgeRendersAllFourTheSame drives the pinned pre-fix
// mailcmd.go and requires the GUARD to fail BY VALUE on it.
func TestControlThePreFixPurgeRendersAllFourTheSame(t *testing.T) {
	if testing.Short() {
		t.Skip("the overlay control shells out to go test; skipped only under -short, " +
			"never as a pass")
	}
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	work := t.TempDir()
	blob, err := exec.Command("git", "-C", repo, "cat-file", "blob", preFixMailCmdSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixMailCmdSHA, err)
	}
	replacement := filepath.Join(work, "mailcmd_pre_fix.go")
	if err := os.WriteFile(replacement, blob, 0o600); err != nil {
		t.Fatalf("write pinned mailcmd.go: %v", err)
	}
	target := filepath.Join(repo, "cmd", "spore", "mailcmd.go")
	raw, err := json.Marshal(map[string]map[string]string{
		"Replace": {target: replacement},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, raw, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	// Only the guard is selected, so this control cannot recurse into itself.
	cmd := exec.Command("go", "test", "./cmd/spore/", "-count=1",
		"-run", "^"+purgeZeroGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = repo
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	if runErr == nil {
		t.Fatalf("the PRE-FIX purge PASSED the guard, so the guard does not measure the "+
			"defect -- it would be green on a tree that prints one sentence for four "+
			"populations.\n--- overlay output ---\n%s", shortenForReport(text))
	}
	// The failure must be the guard's own assertion, by value. Anything else means
	// the control measured a build or environment problem instead of the defect.
	if !strings.Contains(text, "render BYTE-IDENTICALLY") {
		t.Fatalf("the guard failed for a reason unrelated to this defect, so the control "+
			"measured nothing:\n%s", shortenForReport(text))
	}
	if strings.Contains(text, "build failed") || strings.Contains(text, "undefined:") {
		t.Fatalf("the guard died of a BUILD error against the pinned blob, which measures "+
			"nothing:%s\n%s", "\n", shortenForReport(text))
	}
}
