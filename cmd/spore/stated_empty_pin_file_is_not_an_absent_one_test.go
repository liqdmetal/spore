package main

// A pins.json THAT STATES NOBODY WAS ANNOUNCED AS NO pins.json AT ALL.
//
// THE DEFECT, MEASURED 2026-12-22 ON DESKTOP-V52NF2O by driving the SHIPPING
// armPins twice, once per directory, through the same call `mailbox run` and
// `mailbox host` make:
//
//	dir with no pins.json            -> "sender pinning NOT ARMED — no -pin and no pins.json, ..."
//	dir with pins.json = {"pins":[]} -> "sender pinning NOT ARMED — no -pin and no pins.json, ..."
//
// BYTE-IDENTICAL. The second sentence names a file that is sitting on disk. Both
// directories produced the same EMPTY pin list -- which is correct, because
// parsePinFile deliberately keeps an explicitly empty allowlist as the
// documented un-pinned mode -- and armPins then rendered that one empty list as
// one cause.
//
// WHY IT MATTERS, and why the remedy being right is not enough. The remedy both
// sentences name ("pin a contact's sig key") is correct in both states. The
// CAUSE was false in one: an operator who wrote {"pins":[]} to state "I have
// pinned nobody" is told there is no pins.json, which reads as "my file was not
// found" -- and the action that follows from that reading is to create a file
// that already exists. `mailbox list` was ALREADY telling the truth about the
// same bytes: reportArmState prints "sender pin list: stated EMPTY in pins.json
// -- no sender is pinned". So two surfaces of one product disagreed about one
// file, and the start-up one -- the one every daemon prints first -- was the
// wrong one.
//
// THIS IS THE SAME CLASS parsePinFile'S OWN COMMENT CLAIMS TO HAVE CLOSED. That
// comment says "Absence of the FILE is the un-pinned mode; a file that IS there
// has to say what it means." The reader honours it; the announcement did not.
//
// THE FIX IS A CAUSE, NOT A POLICY. Nothing about which keys are armed changed.
// pinsFromFileWithState returns the same pin list pinsFromFile did, plus what
// the file turned out to BE, and cause() names the state it was handed. An
// absent file still renders the original sentence word for word, because that
// sentence was always true for it.

import (
	"bytes"
	"flag"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// : cmd/spore/mailboxcmd.go BEFORE the fix, pinned as a literal blob sha so the
// : control below cannot be satisfied by the tree it is meant to catch. Never
// : `HEAD:`.
const pinCauseFixPreFixBlob = "225bf8c05a552db6673da9556876e6bc7dc118d3"

// armLogForState runs the SHIPPING armPins over a directory, through the same
// descriptor construction mailboxCodec uses, and returns what it logged.
//
// It drives the real helpers rather than building a pinSources literal so the
// test cannot pass by asserting a descriptor the product never constructs.
func armLogForState(t *testing.T, dir string) string {
	t.Helper()
	sc, err := secure.NewRecvCodec(whisper.CanonicalCodec{}, bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("build recv codec: %v", err)
	}
	fs := flag.NewFlagSet("mailbox run", flag.ContinueOnError)
	var pins repeatedPins
	fs.Var(&pins, "pin", "pin a sender's Ed25519 signing key")

	filePins, fileState := pinsFromFileWithState(dir)
	merged := append(pinsFromFlags(fs), filePins...)
	src := pinSourcesFor(fs, mailboxPinsFile).withFileState(fileState)

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	armPins(sc, merged, "mailbox", src)
	return buf.String()
}

// emptyMailboxWithPins writes exactly these bytes as pins.json into a fresh dir.
func emptyMailboxWithPins(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, mailboxPinsFile), []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", mailboxPinsFile, err)
	}
	return dir
}

// ------------------------------------------------------------------ premise --

// TestThePinnedBlobIsPreFix keeps the control honest. If this blob ever carried
// the fix, the by-value arm below would measure the fix against itself and pass
// for the wrong reason.
func TestThePinnedBlobIsPreFix(t *testing.T) {
	src := gitBlob(t, pinCauseFixPreFixBlob)
	if strings.Contains(src, "pinFileStatedEmpty") || strings.Contains(src, "withFileState") {
		t.Fatalf("the pinned blob %s already carries the fix; it is not the "+
			"pre-fix source, so the control below proves nothing", pinCauseFixPreFixBlob)
	}
	// The pre-fix cause had exactly one sentence per branch and no state.
	if !strings.Contains(src, `return "no -pin and no " + s.file`) {
		t.Fatalf("the pinned blob does not contain the pre-fix cause sentence "+
			"%q, so this is the wrong blob: %s",
			`return "no -pin and no " + s.file`, pinCauseFixPreFixBlob)
	}
}

// ------------------------------------------------------------------- guards --

// TestAStatedEmptyPinFileIsNotAnAbsentOne is the guard. It FAILS on the
// pre-fix tree, where both directories render the identical sentence.
func TestAStatedEmptyPinFileIsNotAnAbsentOne(t *testing.T) {
	absent := armLogForState(t, t.TempDir())
	stated := armLogForState(t, emptyMailboxWithPins(t, `{"pins":[]}`))

	// PREMISE: both are unarmed, so the two arms compare two statements about
	// the same enforcement state rather than an armed/unarmed pair.
	for name, got := range map[string]string{"absent": absent, "stated-empty": stated} {
		if !strings.Contains(got, "NOT ARMED") {
			t.Fatalf("premise: the %s directory produced no NOT ARMED line, so "+
				"the comparison below measures nothing. log=%q", name, got)
		}
	}

	// THE ON-DISK FACT DIFFERS, so the sentence must.
	if absent == stated {
		t.Fatalf("a pins.json containing {\"pins\":[]} and a directory with no "+
			"pins.json produced the BYTE-IDENTICAL line:\n  %q\nThat tells the "+
			"operator who wrote an explicit empty allowlist that their file is "+
			"missing, and the action that follows -- create pins.json -- is "+
			"already done", strings.TrimSpace(absent))
	}

	// The absent case keeps the original sentence: it was always true there.
	if !strings.Contains(absent, "no -pin and no "+mailboxPinsFile) {
		t.Errorf("an ABSENT pins file no longer names its absence plainly: %q", absent)
	}

	// The stated-empty case must say the file exists and states nobody.
	if !strings.Contains(stated, "EMPTY") {
		t.Errorf("a stated-empty allowlist does not say EMPTY, so it is still "+
			"indistinguishable from a missing file at a glance: %q", stated)
	}
	if !strings.Contains(stated, mailboxPinsFile) {
		t.Errorf("a stated-empty allowlist stopped naming the file it read: %q", stated)
	}
	// Naming an absence over a file that is present is the defect itself.
	if strings.Contains(stated, "no "+mailboxPinsFile) {
		t.Errorf("a pins.json that EXISTS is still announced as absent: %q", stated)
	}
}

// TestTheStartUpAndListSurfacesAgreeOnOneFile drives BOTH surfaces over the same
// directory. The fix is only correct if they now say the same thing about the
// same bytes -- before it, `mailbox list` said "stated EMPTY" while start-up
// said "no pins.json".
func TestTheStartUpAndListSurfacesAgreeOnOneFile(t *testing.T) {
	dir := emptyMailboxWithPins(t, `{"pins":[]}`)

	startUp := armLogForState(t, dir)

	// reportArmState prints to stdout; capture it the same way the pin suite
	// for that surface does.
	listOut := captureStdout(func() { reportArmState(dir) })

	// PREMISE: the list surface really did speak about this file.
	if !strings.Contains(listOut, "EMPTY") {
		t.Fatalf("premise: mailbox list did not report the stated-empty "+
			"allowlist, so there is no second opinion to agree with: %q", listOut)
	}
	if !strings.Contains(startUp, "EMPTY") {
		t.Errorf("mailbox list calls this file stated-EMPTY in pins.json while "+
			"start-up calls it absent:\n  list:    %q\n  startup: %q",
			strings.TrimSpace(listOut), strings.TrimSpace(startUp))
	}
}

// ----------------------------------------------------------------- controls --

// preFixEmptyCauseSentence is the PRE-FIX cause computation, copied BY VALUE from blob
// pinCauseFixPreFixBlob. It existed only as a method on a descriptor with no
// file state, which is the whole defect: it had no way to tell one empty list
// from another.
func preFixEmptyCauseSentence(pinFile string) string {
	cause := "no -pin and no " + pinFile
	if pinFile == "" {
		cause = "no -pin, and this path reads no pins file"
	}
	return cause
}

// TestControlThePreFixSentenceCannotDistinguishTheStates is the negative
// control. It asserts what the pre-fix code ACTUALLY did -- one sentence for
// both states -- rather than the worse behaviour a fix's story would imply.
func TestControlThePreFixSentenceCannotDistinguishTheStates(t *testing.T) {
	absent := preFixEmptyCauseSentence(mailboxPinsFile)
	statedEmpty := preFixEmptyCauseSentence(mailboxPinsFile)

	if absent != statedEmpty {
		t.Fatalf("the pre-fix cause was a function of the FILENAME only, so it "+
			"could not distinguish the two states; it now does (%q vs %q), which "+
			"means this control no longer describes the blob", absent, statedEmpty)
	}
	if strings.Contains(absent, "EMPTY") {
		t.Fatalf("the pre-fix sentence already said EMPTY, so the guard above "+
			"would pass on the pre-fix tree: %q", absent)
	}

	// And the shipped code, driven the same way, DOES distinguish them -- which
	// is what makes the guard load-bearing rather than vacuous.
	// Drive BOTH shipping branches: `mailbox run` registers -pin, `mailbox host`
	// does not, and the collision was present on each. A fix on one branch only
	// would leave half the product saying the wrong thing.
	for _, branch := range []struct {
		name string
		fs   *flag.FlagSet
	}{
		{"with -pin (mailbox run)", pinFlagSet(t)},
		{"no -pin (mailbox host)", pinFlagSetNoPin(t)},
	} {
		src := pinSourcesFor(branch.fs, mailboxPinsFile)
		shippedAbsent := src.cause()
		shippedStated := src.withFileState(pinFileStatedEmpty).cause()
		if shippedAbsent == shippedStated {
			t.Fatalf("the shipped cause on the %s branch still cannot "+
				"distinguish an absent file from a stated-empty one: both render %q",
				branch.name, shippedAbsent)
		}
		if strings.Contains(shippedStated, "EMPTY") != true {
			t.Fatalf("the %s branch states an empty allowlist without saying "+
				"EMPTY: %q", branch.name, shippedStated)
		}
	}
}

// TestTheDirectoryThisPinProbesIsARealMailboxDir keeps the fixture honest: the
// stated-empty directory must actually parse as a stated-empty list, or the
// guard above would be comparing against a malformed file and passing for the
// wrong reason.
func TestTheDirectoryThisPinProbesIsARealMailboxDir(t *testing.T) {
	dir := emptyMailboxWithPins(t, `{"pins":[]}`)
	pins, state := pinsFromFileWithState(dir)
	if len(pins) != 0 {
		t.Fatalf("premise: {\"pins\":[]} yielded %d pin(s); an explicitly empty "+
			"allowlist must arm nothing", len(pins))
	}
	if state != pinFileStatedEmpty {
		t.Fatalf("premise: the file states an empty allowlist but was classified "+
			"%v, so the guard above is not testing the state it names", state)
	}

	absentDir := t.TempDir()
	if _, got := pinsFromFileWithState(absentDir); got != pinFileAbsent {
		t.Fatalf("premise: a directory with no pins file was classified %v", got)
	}

	// The two must not collapse into one value.
	if _, a := pinsFromFileWithState(absentDir); a == state {
		t.Fatal("absent and stated-empty are the same enum value, which is the " +
			"defect this file exists to prevent")
	}
}

// TestTheMailboxPathActuallyReadsTheFileState guards the wiring: mailboxCodec
// is where the start-up line comes from, so if it stops attaching the state the
// fix is dead code no matter what the unit arms above prove.
func TestTheMailboxPathActuallyReadsTheFileState(t *testing.T) {
	dir := emptyMailboxWithPins(t, `{"pins":[]}`)
	m, err := mailbox.Open(dir, nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	fs := flag.NewFlagSet("mailbox host", flag.ContinueOnError)
	fs.String("chain", "evm", "chain backend")

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	_ = mailboxCodec(fs, m, "mailbox host")
	out := buf.String()

	if !strings.Contains(out, "NOT ARMED") {
		t.Fatalf("premise: the mailbox path logged no arm-state line: %q", out)
	}
	if !strings.Contains(out, "EMPTY") {
		t.Errorf("mailboxCodec does not pass the pins-file state to the "+
			"announcement, so the fix is unreachable from the product: %q", out)
	}
}
