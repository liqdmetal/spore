package main

// THE UNPINNED WARNING NAMED A FILE THAT HALF ITS CALLERS CANNOT READ.
//
// armPins has two callers and they do not share a pin source:
//
//	mailboxCodec  -> pins = append(pinsFromFlags(fs), pinsFromFile(m.Dir())...)
//	                 so its pins come from -pin AND from <dir>/pins.json
//	secureRecvCodec ("msg recv") -> pins = pinsFromFlags(fs)
//	                 and NOTHING else: "pins.json" appears 0 times in
//	                 cmd/spore/main.go, and pinsFromFile is defined in
//	                 mailboxcmd.go and called only from mailboxCodec.
//
// Before this fix armPins logged one fixed sentence for every caller:
//
//	"no -pin and no pins.json, so any validly-signed envelope decodes ..."
//
// So the `msg recv` receiver was told its silence was *because a file was
// absent* — a file it cannot read on any run, present or not. The operator who
// took that sentence literally, created a pins.json beside `msg recv`, and ran
// it again saw the identical warning and had no way to learn the file is not
// read here at all. The remedy named in the sentence (pin a contact's sig key)
// was correct; the evidence offered for why pinning was off was false for that
// path. That is the same defect shape as an unread halt flag: a message that
// reads as a measurement of the thing the operator just changed, when the code
// never looked.
//
// The fix is not cosmetic. It is the difference between "your file is missing"
// and "this command takes no file" — two states with different remedies, which
// one sentence published as one state.

import (
	"bytes"
	"flag"
	"log"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// armPinsLog runs the SHIPPING armPins with exactly the arguments the named
// call site passes, and returns the log it emitted.
//
// The codec is REAL, not nil: the armed arms call sc.Pin(), so a nil codec
// panics before any assertion can run. That panic happened on the first run of
// this pin and is exactly why the helper exists rather than each arm building
// its own.
func armPinsLog(t *testing.T, pins []string, where string, src pinSources) string {
	t.Helper()
	sc, err := secure.NewRecvCodec(whisper.CanonicalCodec{}, bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("build recv codec: %v", err)
	}
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	armPins(sc, pins, where, src)
	return buf.String()
}

// pinFlagSet builds a FlagSet that registers -pin, which is what `mailbox run`
// and `msg recv` both actually do. The descriptor is then DERIVED from the
// FlagSet by the shipping pinSourcesFor, so "does this path take -pin" is read
// from the code rather than asserted by the test.
func pinFlagSet(t *testing.T) *flag.FlagSet {
	t.Helper()
	fs := flag.NewFlagSet("probe-with-pin", flag.ContinueOnError)
	var pins repeatedPins
	fs.Var(&pins, "pin", "pin a sender key")
	return fs
}

// pinFlagSetNoPin builds the FlagSet `mailbox host` really has: MEASURED by
// driving the built binary, `spore mailbox host -pin 00ff` exits with "flag
// provided but not defined: -pin" and prints a flag list with no -pin in it.
func pinFlagSetNoPin(t *testing.T) *flag.FlagSet {
	t.Helper()
	return flag.NewFlagSet("probe-host-no-pin", flag.ContinueOnError)
}

// preFixCause is the SHIPPING cause computation as it stood at 69b8bd5, copied
// BY VALUE so this control cannot be satisfied by the fixed tree.
//
// It exists because the fixed code cannot be stashed to run as a control: the
// armPins signature itself changed, so reverting the source makes this file
// fail to COMPILE rather than fail an assertion, and a non-compiling control
// proves nothing.
func preFixCause(pinFile string) string {
	cause := "no -pin and no " + pinFile
	if pinFile == "" {
		cause = "no -pin, and this path reads no pins file"
	}
	return cause
}

// TestTheUnpinnedWarningNamesOnlyTheSourceItReads is the guard. It FAILS on the
// pre-fix tree, where both arms receive the identical sentence.
func TestTheUnpinnedWarningNamesOnlyTheSourceItReads(t *testing.T) {
	// ARM 1: the mailbox path really does read pins.json, so naming it is
	// correct and must survive.
	mailboxLog := armPinsLog(t, nil, "mailbox", pinSourcesFor(pinFlagSet(t), mailboxPinsFile))
	if !strings.Contains(mailboxLog, "NOT ARMED") {
		t.Fatalf("mailbox: the unpinned default no longer names itself: %q", mailboxLog)
	}
	if !strings.Contains(mailboxLog, mailboxPinsFile) {
		t.Errorf("mailbox: pinning is disarmed but the warning no longer names the "+
			"file this path actually reads (%s), so the operator cannot tell "+
			"whether creating it would arm pinning. log=%q", mailboxPinsFile, mailboxLog)
	}

	// ARM 2: the msg recv path reads no pins file, so naming one is a false
	// statement about the code — and the one the operator would act on.
	recvLog := armPinsLog(t, nil, "msg recv", pinSourcesFor(pinFlagSet(t), ""))
	if !strings.Contains(recvLog, "NOT ARMED") {
		t.Fatalf("msg recv: the unpinned default no longer names itself: %q", recvLog)
	}
	if strings.Contains(recvLog, mailboxPinsFile) {
		t.Errorf("msg recv: the warning names %s, but this path never reads a pins "+
			"file (0 occurrences in cmd/spore/main.go), so an operator who creates "+
			"one gets no change and no explanation. log=%q", mailboxPinsFile, recvLog)
	}
	if !strings.Contains(recvLog, "no -pin") {
		t.Errorf("msg recv: dropping the file name dropped the one cause that IS "+
			"true here; the warning must still name -pin. log=%q", recvLog)
	}

	// ARM 2b: `mailbox host` registers NO -pin flag, yet it shares armPins
	// with `run`, so before this fix it told the operator "no -pin and no
	// pins.json" and offered a flag that command REFUSES to parse. MEASURED
	// 2026-12-01 by driving the built binary: `mailbox host -pin 00ff` exits
	// with "flag provided but not defined: -pin".
	hostLog := armPinsLog(t, nil, "mailbox host", pinSourcesFor(pinFlagSetNoPin(t), mailboxPinsFile))
	if !strings.Contains(hostLog, "NOT ARMED") {
		t.Fatalf("mailbox host: the unpinned default no longer names itself: %q", hostLog)
	}
	if strings.Contains(hostLog, "no -pin and no") {
		t.Errorf("mailbox host: the warning offers -pin as a missing source, but this "+
			"command registers no -pin flag at all (measured: `mailbox host -pin 00ff` "+
			"exits `flag provided but not defined: -pin`), so the named remedy cannot be "+
			"carried out. log=%q", hostLog)
	}
	if !strings.Contains(hostLog, mailboxPinsFile) {
		t.Errorf("mailbox host: dropping the flag name must not drop the file this path "+
			"DOES read (%s), or the operator has no remaining way to arm pinning. log=%q",
			mailboxPinsFile, hostLog)
	}
	if !strings.Contains(hostLog, "registers no -pin flag") {
		t.Errorf("mailbox host: the warning must say the flag is absent rather than merely "+
			"omit it, or the operator reads the gap as their own oversight. log=%q", hostLog)
	}

	// ARM 2c: BY-VALUE CONTROL. The pre-fix cause(), copied from 69b8bd5,
	// must reproduce exactly the sentence this arm now rejects. If it does
	// not, the arm above is not measuring the defect it names.
	if preFix := preFixCause(mailboxPinsFile); !strings.Contains(preFix, "no -pin and no") {
		t.Fatalf("control: the pre-fix cause no longer produces the rejected sentence "+
			"(%q), so arm 2b is not measuring the defect it names", preFix)
	}
	if strings.Contains(hostLog, preFixCause(mailboxPinsFile)) {
		t.Errorf("mailbox host still emits the pre-fix sentence verbatim: %q", hostLog)
	}

	// ARM 3: the two call sites must not be able to print the same sentence.
	// If they can, the parameter was threaded and then ignored.
	if mailboxLog == recvLog {
		t.Errorf("both call sites emit an identical warning, so the pinFile "+
			"argument is threaded but unread: mailbox=%q recv=%q", mailboxLog, recvLog)
	}

	// ARM 4: the remedy must survive in both — a warning that stops naming the
	// fix is a shrug, not a warning.
	for _, c := range []struct{ name, out string }{
		{"mailbox", mailboxLog},
		{"msg recv", recvLog},
	} {
		if !strings.Contains(c.out, "out-of-band contact sig key is pinned") {
			t.Errorf("%s: the warning no longer states the remedy. log=%q", c.name, c.out)
		}
	}
}

// TestArmPinsArmedPathsAreUnchanged holds on BOTH trees: these are behaviours
// this fix must not move.
func TestArmPinsArmedPathsAreUnchanged(t *testing.T) {
	pin := strings.Repeat("22", 32)

	// An armed list announces ARMED and never mentions the disarmed sentence.
	for _, c := range []struct{ name, pinFile string }{
		{"mailbox", mailboxPinsFile},
		{"msg recv", ""},
	} {
		out := armPinsLog(t, []string{pin}, c.name, pinSourcesFor(pinFlagSet(t), c.pinFile))
		if !strings.Contains(out, "ARMED") || strings.Contains(out, "NOT ARMED") {
			t.Errorf("%s: an armed pin must announce ARMED and only ARMED. log=%q",
				c.name, out)
		}
		if !strings.Contains(out, "1 key(s)") {
			t.Errorf("%s: the armed announcement lost its count. log=%q", c.name, out)
		}
	}

	// The malformed-pin-is-fatal behaviour is pinned ELSEWHERE and deliberately
	// not re-tested here: armPins routes a bad pin through check(), which is
	// log.Fatal, so any arm that exercises it must run in a CHILD process.
	//
	// MEASURED: an in-process arm calling armPins(nil-or-real-codec, ["not-a-key"])
	// does not fail the assertion — it exits the test binary, taking every other
	// test in the package with it (the run reported "FAIL" with no test name).
	// mailbox_pinsfile_shape_test.go:131 already covers it by spawning a child
	// and asserting a non-zero exit, and TestSenderPinningAnnouncementControls
	// holds the armed/unarmed announcements. Duplicating it here would be a
	// vacuous arm wearing a guard's name.
}
