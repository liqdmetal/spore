// A mailbox that NEVER EXISTED rendered exactly like a mailbox with no mail,
// and listing it CREATED one.
//
// THE DEFECT
// ----------
// mailbox.Open calls os.MkdirAll on the directory it is given -- that is right
// for every writer, because "open my mailbox" is a request to have one. But
// `spore mailbox list` is a READ, and it reaches the same Open. So pointing it
// at a path that holds nothing did two things the operator was never told:
//
//   - it created the directory and minted a long-term key file inside it;
//   - with no messages in the store it just created, it printed "no messages".
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O with the built binary, two runs
// differing only in whether the directory was already there:
//
//   $ spore mailbox list -dir <never created>   ->  "no messages"  rc 0
//   $ spore mailbox list -dir <exists, empty>   ->  "no messages"  rc 0
//
//   sha256 of the two renderings                 7972823adaaf888e (IDENTICAL)
//   files under the "never created" path         key
//   files under the existing empty path          key
//
// Row one is the sharp one. The recipient asked about a mailbox; the command
// made one, discarded its private key into a path they had not chosen to
// populate, and answered "no messages" -- which is the truthful answer about
// the store it invented and a false answer about what they asked. The two
// situations have OPPOSITE remedies: an empty mailbox needs nothing, while a
// mistyped path means the mail they are looking for is somewhere else and the
// key just minted here is not the key that can open it.
//
// This is the standing defect class on this lane (ABSENT != ZERO) at the level
// of the DIRECTORY rather than its contents: "asked, and there was nothing
// there" must never render identically to "asked about something that was not
// there at all".
//
// WHAT IS AND IS NOT CLAIMED
// --------------------------
// Nothing about Open changes and no writer is touched: creating a mailbox on
// first write is correct and stays. This pin is about the READ surface stating
// which of the two situations it met, and about it saying that the listing is
// what created the directory. The command still exits 0 -- refusing a read of
// a path the operator named would be a behaviour change with no defect behind
// it, and an operator who is about to `mailbox run` on a fresh path is doing
// something legitimate.
//
// Every arm below calls the SHIPPING mailboxList. A re-implementation inside
// the test would pass while the command stayed broken.
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// neverCreated returns a path that does not exist. t.TempDir() itself exists,
// so it has to be joined INTO it -- using the TempDir path directly is the way
// this pin would quietly measure the other situation.
func neverCreated(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "no-mailbox-here")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("premise: %s already exists, so this arm would measure an "+
			"existing empty mailbox instead of an absent one", dir)
	}
	return dir
}

// existingEmpty mints a real mailbox and returns its dir.
func existingEmpty(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := mailbox.Open(dir, nil); err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}
	return dir
}

// ---------------------------------------------------------------- the guards

// TestAMailboxThatNeverExistedIsNotAnEmptyOne is the pin.
func TestAMailboxThatNeverExistedIsNotAnEmptyOne(t *testing.T) {
	dir := neverCreated(t)

	out := runMailboxList(t, dir)
	trimmed := strings.TrimSpace(out)

	if trimmed == "no messages" {
		t.Fatalf("a path that held no mailbox rendered exactly like a mailbox "+
			"with no mail: %q. The same words now describe two situations with "+
			"opposite remedies, and the operator cannot tell that the mail they "+
			"are looking for is somewhere else.", trimmed)
	}
	if !strings.Contains(out, "did not exist") {
		t.Fatalf("the surface did not state that no mailbox was at this path "+
			"before it was opened: %q", out)
	}
}

// TestTheListingStatesThatItIsWhatCreatedTheDirectory pins the second half:
// the side effect has to be announced, not just the starting state.
//
// A guard that only reported "no mailbox was here" would still leave the
// operator guessing whether the empty mailbox in front of them is the one they
// meant to ask about, or one this command just made.
func TestTheListingStatesThatItIsWhatCreatedTheDirectory(t *testing.T) {
	dir := neverCreated(t)

	out := runMailboxList(t, dir)

	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("premise: the listing was expected to create the directory "+
			"(mailbox.Open does MkdirAll) and did not: %v. If Open stops "+
			"creating, this arm is measuring nothing and the guard above is "+
			"the only one that still applies.", err)
	}
	// Case-insensitive because the renderer shouts CREATED mid-sentence; a
	// byte-exact search would red on a wording change that changed no fact.
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "created") {
		t.Fatalf("listing an absent mailbox created the directory silently: "+
			"%q. The operator is left with an empty mailbox and a fresh key at "+
			"a path they named for a read, with no statement that this command "+
			"is what put them there.", out)
	}
}

// ----------------------------------------------- controls, by value on both

// TestControlAnExistingEmptyMailboxStillReadsAsEmpty keeps the fix honest in
// the other direction: the new sentence must be attached to the absent case,
// not printed under every population.
func TestControlAnExistingEmptyMailboxStillReadsAsEmpty(t *testing.T) {
	dir := existingEmpty(t)

	out := runMailboxList(t, dir)
	trimmed := strings.TrimSpace(out)

	if trimmed != "no messages" {
		t.Fatalf("an existing mailbox with no mail no longer reads as %q: %q. "+
			"The absent-mailbox sentence has leaked onto the population it was "+
			"not written for.", "no messages", trimmed)
	}
	lower := strings.ToLower(out)
	if strings.Contains(lower, "did not exist") || strings.Contains(lower, "created") {
		t.Fatalf("an existing mailbox was told it did not exist / was created "+
			"by the read: %q", out)
	}
}

// TestControlAMailboxWithMailDoesNotClaimNonExistence is the second control:
// once there is mail, neither new sentence may appear, because a store with a
// message in it demonstrably existed.
func TestControlAMailboxWithMailDoesNotClaimNonExistence(t *testing.T) {
	dir := existingEmpty(t)
	line := `{"kind":"text","txid":"existed-already","text":"hello"}` + "\n"
	path := filepath.Join(dir, "messages.log")
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatalf("seeding a message: %v", err)
	}

	out := runMailboxList(t, dir)

	if !strings.Contains(out, "#") {
		t.Fatalf("premise: the seeded message did not render as a row, so this "+
			"control measures nothing: %q", out)
	}
	if strings.Contains(strings.ToLower(out), "did not exist") ||
		strings.Contains(strings.ToLower(out), "created") {
		t.Fatalf("a mailbox holding a message was told it did not exist: %q", out)
	}
}
