// A LOOKUP THAT CREATED THE MAILBOX IT LOOKED IN.
//
// THE DEFECT
// ----------
// `spore mailbox get` is a READ, and it reaches the same `mailbox.Open` that
// every writer uses. Open calls `os.MkdirAll` on the directory and mints a
// long-term key file when there is none -- correct for `mailbox run`, which is
// a request to have a mailbox, and a side effect nobody asked for on a lookup.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O with the binary built from HEAD
// ba459d3, two runs differing only in whether the directory already existed:
//
//	$ spore mailbox get -dir <never created>  deadbeef
//	    stderr: no message with id "deadbeef"     rc 1
//	$ spore mailbox get -dir <exists, empty>  deadbeef
//	    stderr: no message with id "deadbeef"     rc 1
//
//	sha256 of the two combined renderings        108fc7c8258a9916  IDENTICAL
//	files under the never-created path           key   (freshly minted)
//
// So a mistyped `-dir` produced byte-identical output to a correct one, and left
// a real private key at a path the operator never meant to populate. The mail
// they are looking for is somewhere else, and the key just written here is not
// the key that can open it -- the two situations have opposite remedies and this
// command gave one answer for both.
//
// This is the standing defect class on this lane (ABSENT != ZERO) at the
// DIRECTORY level. `mailbox list` was taught it in
// mailbox_that_never_existed_is_not_an_empty_one_test.go; this is the second
// read surface reaching the same Open, and the previous run left it explicitly
// as its own item because its absence sentence has a different population (a
// specific id, not an inbox).
//
// WHAT IS AND IS NOT CLAIMED
// --------------------------
// The absence sentence does NOT move: the id really is absent from the readable
// log, and this still exits 1 with the same words. What changes is that the
// answer stops speaking silently for a mailbox this command invented. Nothing is
// refused and nothing is deleted -- Open's MkdirAll is untouched, so every
// writer keeps first-write semantics exactly as before.
//
// Every arm below drives the SHIPPING mailboxGet, in a child process because the
// command calls os.Exit. A re-implementation inside the test would pass while
// the command stayed broken.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// preFixMailboxCmdBlob is cmd/spore/mailboxcmd.go BEFORE this change, at HEAD
// ba459d3. The control below reads it by value, so the defect is shown to have
// existed in the shipped file rather than asserted from memory.
const preFixMailboxCmdBlob = "68baf602d3415e72d2e70762fb0bcfe3f57840c6"

// createdMarker is a phrase ONLY the fix emits. It must not be a substring of
// the pre-fix output, or the guard would pass on the broken tree.
const createdMarker = "CREATED"

// ---------------------------------------------------------------- the guards

// TestALookupDoesNotSilentlyCreateTheMailbox is the pin.
func TestALookupDoesNotSilentlyCreateTheMailbox(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return // the child body is TestMailboxGetAbsenceChildHelper
	}
	dir := neverCreated(t)

	out, code := runMailboxGetChild(t, dir, "deadbeef")

	// PREMISE: the read really did create the directory. If Open ever stops
	// calling MkdirAll, this arm measures nothing and the guard below is the
	// only one that still applies -- say so rather than passing quietly.
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("premise: the lookup was expected to create %s (mailbox.Open "+
			"does MkdirAll) and did not: %v. If Open stops creating, this arm "+
			"is measuring nothing.", dir, err)
	}
	// THE VERDICT DOES NOT MOVE. An absent id is still absent and still exits 1;
	// changing that would be a behaviour change with no defect behind it.
	if code != 1 {
		t.Fatalf("an absent id must still exit 1, got %d:\n%s", code, out)
	}
	if !strings.Contains(out, flatAbsenceSentence) {
		t.Fatalf("the not-found sentence changed, so this is being read as a "+
			"verdict fix rather than a reason fix:\n%s", out)
	}
	if !strings.Contains(out, createdMarker) {
		t.Fatalf("looking up an id in a path that held no mailbox CREATED one "+
			"and said nothing about it:\n%s\n\nThe operator is left with a "+
			"fresh key at a path they named for a read, and no statement that "+
			"this command is what put it there. The mail they are looking for "+
			"is elsewhere and that key cannot open it.", out)
	}
	// The key really is on disk, so the sentence above describes a real side
	// effect and not a warning about a hypothetical one.
	if _, err := os.Stat(filepath.Join(dir, "key")); err != nil {
		t.Fatalf("premise: no key file was minted under %s, so the sentence "+
			"this arm demands would be describing something that did not "+
			"happen: %v", dir, err)
	}
}

// TestTheLookupSaysWhatItDidRatherThanWhatTheListingDid pins the verb.
//
// The sentence was written for `mailbox list` and hard-coded the word "listing".
// Reusing it unchanged on a lookup would tell an operator their LISTING created
// the directory while they ran `get` -- a false statement about which command
// they are looking at, in a message whose only job is to say what happened.
func TestTheLookupSaysWhatItDidRatherThanWhatTheListingDid(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return
	}
	dir := neverCreated(t)

	out, _ := runMailboxGetChild(t, dir, "deadbeef")
	lower := strings.ToLower(out)

	if !strings.Contains(lower, strings.ToLower(createdMarker)) {
		t.Fatalf("premise: the creation was not announced at all, so the verb "+
			"cannot be checked:\n%s", out)
	}
	if strings.Contains(lower, "listing created") {
		t.Fatalf("a lookup told the operator their LISTING created the "+
			"directory while they ran `mailbox get`:\n%s", out)
	}
	if !strings.Contains(lower, "lookup") {
		t.Fatalf("the announcement did not name the command that caused the "+
			"side effect:\n%s", out)
	}
}

// -------------------------------------------------------------- the controls

// TestControlAnExistingEmptyMailboxSaysNothing is the control in the other
// direction: the new sentence must be attached to the ABSENT case only.
func TestControlAnExistingEmptyMailboxSaysNothing(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return
	}
	dir := existingEmpty(t)

	out, code := runMailboxGetChild(t, dir, "deadbeef")

	if code != 1 {
		t.Fatalf("premise: an absent id in an existing mailbox must exit 1, "+
			"got %d:\n%s", code, out)
	}
	if !strings.Contains(out, flatAbsenceSentence) {
		t.Fatalf("premise: the not-found sentence did not render, so this "+
			"control measures nothing:\n%s", out)
	}
	if strings.Contains(out, createdMarker) || strings.Contains(strings.ToLower(out), "did not exist") {
		t.Fatalf("an existing mailbox was told it did not exist / was created "+
			"by this read:\n%s", out)
	}
}

// TestControlALookupOfARealMessageSaysNothingAboutCreation is the second
// control: once the id is found, no creation sentence may appear, because the
// directory demonstrably existed and held the message.
func TestControlALookupOfARealMessageSaysNothingAboutCreation(t *testing.T) {
	if os.Getenv(getAbsenceChildEnv) == "1" {
		return
	}
	dir := existingEmpty(t)
	seedReadableMessages(t, dir, 1)

	out, code := runMailboxGetChild(t, dir, "tx-a")

	if code != 0 {
		t.Fatalf("premise: a real id must be found and exit 0, got %d:\n%s", code, out)
	}
	if strings.Contains(out, createdMarker) || strings.Contains(strings.ToLower(out), "did not exist") {
		t.Fatalf("a lookup that FOUND its message was told the mailbox did not "+
			"exist / was created by the read:\n%s", out)
	}
}

// TestControlThePinnedPreFixFileCreatedSilently reads the pre-fix blob BY VALUE.
//
// WHAT THIS ARM ESTABLISHES: the pinned blob really is the pre-fix file, it
// really reached Open with no existence check, and the fix is not already in it.
// That is enough to know the defect was real and what it said. It is NOT counted
// as a behavioural control, and must not be read as one -- the behavioural
// controls above drive the shipping command.
func TestControlThePinnedPreFixFileCreatedSilently(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}
	preFix, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixMailboxCmdBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v",
			preFixMailboxCmdBlob, err)
	}
	source := string(preFix)

	// THE CONTROL'S SUBJECT MUST BE THE PRE-FIX FILE, AND THE ASSERTION HAS TO
	// NAME THE RIGHT ABSENCE. `dirExistedBeforeOpen` ALREADY EXISTS in this blob:
	// the `mailbox list` fix added the helper one commit earlier. So testing for
	// the SYMBOL reds on a correct pre-fix file -- which is exactly what my first
	// draft did. What is absent is its USE FROM mailboxGet, and that is the
	// defect: the helper was sitting right there and this command did not call it.
	if strings.Contains(source, `stateAbsentMailbox(*dir, existed, "this lookup")`) {
		t.Fatalf("the pinned blob %s already announces the lookup's creation, "+
			"so it is not the pre-fix tree: the defect this guard bounds cannot "+
			"be shown to have existed", preFixMailboxCmdBlob[:12])
	}
	// POSITIVE CONTROL on the same reader: the helper IS present and IS used by
	// the listing, so the absence above is the absence of the GET call site and
	// not a failed read of the file.
	if !strings.Contains(source, "func dirExistedBeforeOpen(") ||
		!strings.Contains(source, "stateAbsentMailbox(*dir, existed)") {
		t.Fatalf("the pinned blob %s does not carry the list-side helper and "+
			"call, so this control is not reading the shape it names",
			preFixMailboxCmdBlob[:12])
	}
	// POSITIVE CONTROL on the same reader: the blob IS this file and carries the
	// command under test, so the absence above is an absence of the FIX and not
	// a failed read.
	if !strings.Contains(source, "func mailboxGet(") {
		t.Fatalf("the pinned blob %s does not contain mailboxGet, so the "+
			"absence above is a failed read rather than a real pre-fix state",
			preFixMailboxCmdBlob[:12])
	}
	// And it reached Open with nothing between, which is the defect itself. The
	// anchor is the flag-error exit that precedes it; an earlier draft keyed on
	// `fs.Parse(args)` and missed, because the call is `_ = fs.Parse(args)` and
	// four lines of usage/exit sit between the two.
	if !strings.Contains(source, "os.Exit(2)\n\t}\n\tm, err := mailbox.Open(") {
		t.Fatalf("the pre-fix mailboxGet did not open the store immediately "+
			"after rejecting bad flags, so this control is not reading the "+
			"shape it names")
	}
}
