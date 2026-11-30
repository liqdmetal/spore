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
func armPinsLog(t *testing.T, pins []string, where, pinFile string) string {
	t.Helper()
	sc, err := secure.NewRecvCodec(whisper.CanonicalCodec{}, bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("build recv codec: %v", err)
	}
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	armPins(sc, pins, where, pinFile)
	return buf.String()
}

// TestTheUnpinnedWarningNamesOnlyTheSourceItReads is the guard. It FAILS on the
// pre-fix tree, where both arms receive the identical sentence.
func TestTheUnpinnedWarningNamesOnlyTheSourceItReads(t *testing.T) {
	// ARM 1: the mailbox path really does read pins.json, so naming it is
	// correct and must survive.
	mailboxLog := armPinsLog(t, nil, "mailbox", mailboxPinsFile)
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
	recvLog := armPinsLog(t, nil, "msg recv", "")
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
		if !strings.Contains(c.out, "pin a contact's sig key") {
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
		out := armPinsLog(t, []string{pin}, c.name, c.pinFile)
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
