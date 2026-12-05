// `mailbox get` answered a four-way question with one flat sentence.
//
// THE DEFECT
// ----------
// `internal/mailbox` tolerates corruption by design: a full read SKIPS every
// line it can neither decrypt nor parse, so `MessageLog.All()` -- and therefore
// `Mailbox.Get` -- sees only the lines this key could open. `mailbox list` was
// taught (twice) to state that its rows are not the whole log: once for the
// empty case, once for the non-empty case.
//
// `mailbox get` was not. Its lookup walks the SAME filtered slice, and when the
// id is not in it the command prints exactly
//
//	no message with id "<id>"
//
// and exits 1. That sentence is TRUE about the slice and FALSE about the
// mailbox whenever the log holds an unreadable line: the message may be sitting
// on disk, sealed and intact, under a key or a reader this process does not
// have. The reader is then told the message never arrived, and the two facts
// have opposite remedies:
//
//	never arrived          ask the sender to resend (nothing here can change)
//	wrong / rotated key    find the right key; the bytes are preserved for it
//	schema this build lacks  fix the READER; the plaintext is recoverable NOW
//
// MEASURED 2026-12-13 on DESKTOP-V52NF2O at 57ff311, driving the shipping
// `mailboxGet` in a child process over a mailbox holding two readable messages
// and one line sealed under a DIFFERENT key:
//
//	Get("<absent>")    -> store.ErrNotFound
//	CorruptLogLines()  -> 1
//	stderr             -> no message with id "<absent>"
//	stdout             -> (nothing)
//	exit               -> 1
//
// So the one surface an operator reaches for when a message is missing was the
// one surface that never mentioned the reason it might be missing. The counter
// that distinguishes the cases was already computed by the lookup itself (a
// full read refreshes it) and read by nobody on this path.
//
// WHAT IS CLAIMED, AND WHAT IS NOT
// --------------------------------
// Nothing newly decrypts, and the VERDICT is untouched: an id that is not in
// the readable log still exits 1 and still says so. The claim is only that the
// absence is no longer presented as proof the message never arrived, and that
// the classes present are named with the remedy each one has -- reusing the one
// rendering `mailbox list` already prints, so two surfaces cannot describe one
// log two ways.
//
// WHY A CHILD PROCESS
// -------------------
// `mailboxGet` calls `os.Exit(1)` on the not-found path -- the defect's own
// user-visible consequence. An in-process arm would kill the test binary, so
// the guard re-executes this test binary and calls the SHIPPED `mailboxGet`
// with real argv. Nothing here names a symbol the fix adds, so every arm
// COMPILES on the pinned pre-fix tree and fails there by BEHAVIOUR.
//
// THE CONTROLS ARE THE POINT. A guard asserting "some extra line appeared"
// passes on any tree if the child never ran or printed nothing. So:
//
//	CONTROL  a CLEAN log with a missing id must still print the flat sentence
//	         and must NOT gain a corrupt clause
//	CONTROL  a mailbox whose ONLY line is unreadable must also state it (the
//	         empty-readable case, which is the same fact from the other side)
//	CONTROL  the child harness itself runs and produces output at all
//
// And the BY-VALUE control re-runs the first guard against the pinned pre-fix
// `cmd/spore/mailboxcmd.go` through `go test -overlay`, where it must fail.

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// getAbsenceChildEnv marks the child body, exactly as the msgrecv pin-flag
	// harness does: the helper test is a no-op in the parent.
	getAbsenceChildEnv = "SPORE_MAILBOX_GET_ABSENCE_CHILD"
	getAbsenceDirEnv   = "SPORE_MAILBOX_GET_DIR"
	getAbsenceIDEnv    = "SPORE_MAILBOX_GET_ID"

	// preFixMailboxCmdSHA is cmd/spore/mailboxcmd.go BEFORE this change, as a
	// literal BLOB id. Never a revision expression: `HEAD~1:path` drifts with
	// every later commit, and the control must measure the same bytes for ever.
	preFixMailboxCmdSHA = "8b3f6fd76155006d2ff25348010fad9b1b55ae01"

	// getAbsenceGuardName is the arm the by-value control re-runs under
	// overlay. It must FAIL there.
	getAbsenceGuardName = "TestAnAbsenceIsNotProofTheMessageNeverArrived"

	// flatAbsenceSentence is the pre-existing wording, which must SURVIVE: the
	// fix adds a reason, it does not soften the verdict.
	flatAbsenceSentence = "no message with id"

	// unreadableClauseMarker is a phrase ONLY this fix emits. It must not be a
	// phrase the pre-fix file already carries: "could not be read" is used
	// elsewhere in mailboxcmd.go, so the first draft's marker was present on
	// BOTH trees and the by-value control refused the pin instead of biting.
	// It is deliberately about the LOG rather than about the message, because
	// that is the distinction the defect collapsed.
	unreadableClauseMarker = "may be on disk"
)

// sealUnderWrongKey produces the base64 line shape sealLine writes
// (nonce(24) || XChaCha20 ciphertext), sealed under a key this mailbox does not
// have -- byte-for-byte what a rotated log key leaves behind, and the reason
// Trim preserves such lines verbatim instead of dropping them.
func sealUnderWrongKey(t *testing.T) string {
	t.Helper()
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("key: %v", err)
	}
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatalf("aead: %v", err)
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	return base64.StdEncoding.EncodeToString(a.Seal(nonce, nonce, []byte(`{"TxID":"unopenable"}`), nil))
}

// mailboxWithUnreadableLines builds a real mailbox and appends n lines sealed
// under a key no reader here has.
func mailboxWithUnreadableLines(t *testing.T, n, readable int) string {
	t.Helper()
	dir := corruptTestMailbox(t)
	if readable > 0 {
		seedReadableMessages(t, dir, readable)
	}
	path := filepath.Join(dir, "messages.log")
	// A mailbox seeded with no messages has no log file yet; create it so the
	// append below lands in the same file the reader opens.
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if _, err := mailbox.Open(dir, nil); err != nil {
			t.Fatalf("open mailbox: %v", err)
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatalf("append open: %v", err)
	}
	defer f.Close()
	for i := 0; i < n; i++ {
		if _, err := f.WriteString(sealUnderWrongKey(t) + "\n"); err != nil {
			t.Fatalf("append unreadable line %d: %v", i, err)
		}
	}
	// Prove the fixture is what it claims: the lines must be counted as
	// corrupt, not silently accepted as legacy plaintext or as mail.
	m, err := mailbox.Open(dir, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got := m.CorruptLogLines(); got != n {
		t.Fatalf("fixture wrote %d unreadable line(s) but the mailbox counts %d, so the "+
			"guard below would be measuring a clean log", n, got)
	}
	if st, err := m.Count(); err == nil {
		_ = st // the readable count is proved by the lookup working, not here
	}
	return dir
}

// runMailboxGetChild re-executes this test binary and calls the SHIPPED
// mailboxGet with real argv, returning its combined output and exit code.
func runMailboxGetChild(t *testing.T, dir, id string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0],
		"-test.run=TestMailboxGetAbsenceChildHelper$", "-test.v=false")
	cmd.Env = append(os.Environ(),
		getAbsenceChildEnv+"=1",
		getAbsenceDirEnv+"="+dir,
		getAbsenceIDEnv+"="+id)
	out, _ := cmd.CombinedOutput()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	return string(out), code
}

// TestMailboxGetAbsenceChildHelper is not a test: it is the child body, and it
// only acts when the environment marks it.
func TestMailboxGetAbsenceChildHelper(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) != "1" {
		return
	}
	mailboxGet([]string{"-dir", os.Getenv(getAbsenceDirEnv), os.Getenv(getAbsenceIDEnv)})
	os.Exit(0) // reached only if mailboxGet returned, i.e. the lookup succeeded
}

// ------------------------------------------------------------------ guard --

// TestAnAbsenceIsNotProofTheMessageNeverArrived is the pin.
func TestAnAbsenceIsNotProofTheMessageNeverArrived(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return // the child body is the helper above
	}
	// Two readable messages and ONE line this key cannot open. The id below is
	// absent from the readable log, which is exactly the state a recipient is
	// in when the mail they are looking for is the unopenable line.
	dir := mailboxWithUnreadableLines(t, 1, 2)

	out, code := runMailboxGetChild(t, dir, "never-arrived")

	if !strings.Contains(out, flatAbsenceSentence) {
		t.Fatalf("the not-found sentence changed, so this is being read as a verdict "+
			"fix rather than a reason fix:\n%s", out)
	}
	if code != 1 {
		t.Fatalf("an absent id must still exit 1, got %d:\n%s", code, out)
	}
	if !strings.Contains(out, unreadableClauseMarker) {
		t.Fatalf("`mailbox get` reported an absent id over a log holding an unopenable "+
			"line and said nothing about it, so the reader is told the message never "+
			"arrived when the bytes may be sitting on disk under a rotated key -- "+
			"opposite remedies, one sentence:\n%s", out)
	}
	// The class's OWN remedy, not just the fact of unreadability: a rotated key
	// is what this fixture is, and the one rendering already names it.
	if !strings.Contains(out, "RIGHT KEY") {
		t.Fatalf("the surface stated the log was unreadable without naming the remedy "+
			"that applies to a sealed-shaped line (the right key), so the operator is "+
			"left with no next step:\n%s", out)
	}
}

// TestTheAbsenceClauseFollowsTheLog proves the count is measured, not a
// constant that happens to be 1.
func TestTheAbsenceClauseFollowsTheLog(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return
	}
	one := mailboxWithUnreadableLines(t, 1, 1)
	three := mailboxWithUnreadableLines(t, 3, 1)

	outOne, _ := runMailboxGetChild(t, one, "never-arrived")
	outThree, _ := runMailboxGetChild(t, three, "never-arrived")

	if !strings.Contains(outOne, "1 log line(s)") {
		t.Fatalf("one unreadable line was not stated as one:\n%s", outOne)
	}
	if !strings.Contains(outThree, "3 log line(s)") {
		t.Fatalf("three unreadable lines were not stated as three, so the count is a "+
			"constant rather than a measurement:\n%s", outThree)
	}
}

// --------------------------------------------------------------- controls --

// TestControlACleanLogGainsNoAbsenceClause is the arm that makes the pin
// non-vacuous: on a log with nothing unreadable, the not-found answer must be
// the flat sentence alone. Without it, a guard matching any extra output would
// pass on a tree that printed noise on every miss.
func TestControlACleanLogGainsNoAbsenceClause(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return
	}
	dir := mailboxWithUnreadableLines(t, 0, 2)

	out, code := runMailboxGetChild(t, dir, "never-arrived")

	if code != 1 {
		t.Fatalf("an absent id on a clean log must exit 1, got %d:\n%s", code, out)
	}
	if strings.Contains(out, unreadableClauseMarker) {
		t.Fatalf("a CLEAN log produced the unreadable-log clause, so the guard above "+
			"cannot tell an unreadable log from a readable one:\n%s", out)
	}
}

// TestControlACorruptOnlyLogStatesItToo is the same fact from the other side:
// no readable messages at all, so the lookup has nothing to walk.
func TestControlACorruptOnlyLogStatesItToo(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return
	}
	dir := mailboxWithUnreadableLines(t, 2, 0)

	out, _ := runMailboxGetChild(t, dir, "never-arrived")

	if !strings.Contains(out, "2 log line(s)") {
		t.Fatalf("a log whose every line is unopenable reported nothing about them:\n%s", out)
	}
}

// TestControlAFoundMessageStillPrintsTheRecord keeps the fix off the success
// path: the clause is about an ABSENCE, and a lookup that found its message
// must not be buried under log-state noise.
func TestControlAFoundMessageStillPrintsTheRecord(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return
	}
	dir := mailboxWithUnreadableLines(t, 1, 1)

	out, code := runMailboxGetChild(t, dir, "tx-a")

	if code != 0 {
		t.Fatalf("a present message must exit 0, got %d:\n%s", code, out)
	}
	if !strings.Contains(out, "readable message") {
		t.Fatalf("the found record was not printed:\n%s", out)
	}
}

// TestControlTheChildHarnessRuns proves the harness reaches the shipped
// command at all. A child that never started would make every guard above pass
// by printing nothing, and the clean-log control would pass vacuously too.
func TestControlTheChildHarnessRuns(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return
	}
	dir := mailboxWithUnreadableLines(t, 0, 1)
	out, _ := runMailboxGetChild(t, dir, "never-arrived")
	if strings.TrimSpace(out) == "" {
		t.Fatal("the child produced no output at all, so the guards above measure nothing")
	}
}

// ------------------------------------------------------- the by-value control

// preFixMailboxCmdSource reads the pinned pre-fix blob and refuses a pin aimed
// at the wrong artifact: it must still carry the flat sentence and must NOT
// already state the log's readability on the get path.
func preFixMailboxCmdSource(t *testing.T) string {
	t.Helper()
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", preFixMailboxCmdSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixMailboxCmdSHA, err)
	}
	source := string(out)
	if !strings.Contains(source, flatAbsenceSentence) {
		t.Fatalf("the pinned blob does not contain %q, so it is not the get path: blob=%s",
			flatAbsenceSentence, preFixMailboxCmdSHA)
	}
	if strings.Contains(source, unreadableClauseMarker) {
		t.Fatalf("the pinned blob already contains %q, so it cannot be a negative "+
			"control. blob=%s", unreadableClauseMarker, preFixMailboxCmdSHA)
	}
	return source
}

// overlayRunGuard re-runs one guard subprocess against pinned blobs, using the
// package's shared stub list so a sibling test file naming a post-fix symbol
// cannot turn this control into a build failure.
func overlayRunGuard(t *testing.T, blobs map[string]string, guard string) (string, bool) {
	t.Helper()
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}

	work := t.TempDir()
	replace := map[string]string{}
	for relPath, sha := range blobs {
		out, err := exec.Command("git", "-C", root, "cat-file", "blob", sha).Output()
		if err != nil {
			t.Fatalf("cannot read pinned pre-fix blob %s (%s): %v", sha, relPath, err)
		}
		replacement := filepath.Join(work, strings.ReplaceAll(relPath, "/", "_"))
		if err := os.WriteFile(replacement, out, 0o600); err != nil {
			t.Fatalf("write pinned %s: %v", relPath, err)
		}
		replace[filepath.Join(root, filepath.FromSlash(relPath))] = replacement
	}
	// A test file added after these controls were written can name a symbol the
	// fix adds, and then the pinned tree fails at COMPILE time instead of
	// measuring -- the control reports "the fix is not load-bearing" while
	// having read nothing. The stub list lives in one place for exactly that.
	for _, relPath := range stubOnlyForOverlay {
		stub := filepath.Join(work, strings.ReplaceAll(relPath, "/", "_")+"_stub")
		if err := os.WriteFile(stub, []byte("package main\n"), 0o600); err != nil {
			t.Fatalf("write overlay stub %s: %v", relPath, err)
		}
		replace[filepath.Join(root, filepath.FromSlash(relPath))] = stub
	}

	blob, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./cmd/spore/", "-count=1",
		"-run", "^"+guard+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	return string(combined), runErr == nil
}

// TestTheControlSeesTheDefectOnThePreFixTree drives the pinned pre-fix
// mailboxcmd.go and requires the GUARD to fail BY VALUE on it.
func TestTheControlSeesTheDefectOnThePreFixTree(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return
	}
	preFixMailboxCmdSource(t) // refuses a pin that is not the pre-fix get path
	out, passed := overlayRunGuard(t, map[string]string{
		"cmd/spore/mailboxcmd.go": preFixMailboxCmdSHA,
	}, getAbsenceGuardName)
	if passed {
		t.Fatalf("the guard passed against the pinned pre-fix mailboxcmd.go, so it is "+
			"not load-bearing -- it would be green on a tree that prints the flat "+
			"absence over a log full of lines it could not open.\n--- overlay output ---\n%s",
			shortenForReport(out))
	}
	if !strings.Contains(out, "said nothing about it") &&
		!strings.Contains(out, unreadableClauseMarker) {
		t.Fatalf("the guard failed for a reason unrelated to this defect, so the control "+
			"measured nothing:\n%s", shortenForReport(out))
	}
}

// shortenForReport keeps a failing overlay's output to the part a reader needs;
// `go test` prints the whole compile/test log.
func shortenForReport(s string) string {
	const keep = 4000
	if len(s) <= keep {
		return s
	}
	return s[:keep] + "\n... (truncated)"
}
