package main

// THE `-pin` HELP TOLD THE OPERATOR THE MECHANISM DOES NOT EXIST ON DERO.
//
// `msg recv` registers -pin with this text:
//
//	"Ignored on DERO, whose whisper payloads carry no envelope signer."
//
// and `-chain` DEFAULTS to `dero`. That sentence was true before ed761f4 and
// false after it: the DERO branch of secureRecvCodec now calls
//
//	armPins(sc, pins, "msg recv", pinSourcesFor(fs, ""))
//
// so a pinned contact's key genuinely refuses an envelope signed by anyone else
// on that chain. MEASURED 2026-12-10 through the shipped secureRecvCodec with
// -chain dero -key -pin all set, handing it mallory's signed envelope:
//
//	cause=sender_not_pinned, REFUSED
//
// The same function's own runtime note already said the opposite of the help
// ("refuse any envelope signed by someone else but CANNOT cover non-envelope
// DERO mail"). So the help text and the log disagreed about the same flag in
// the same binary, and the help is the one a user reads BEFORE running it.
//
// WHY THIS IS NOT A COSMETIC DOC FIX. The stale sentence does not merely omit a
// capability, it tells the operator the capability cannot exist. A user who
// reads it concludes pinning is pointless on the default chain and never arms
// it, so the sender authentication ed761f4 made available is shipped-but-
// unreachable for exactly the operators who read the docs. Same defect shape as
// the discarded-pin bug one layer up: enforcement existed and the software said
// it did not.
//
// WHAT THE HELP MUST SAY INSTEAD, and both halves are load-bearing:
//
//   - a pin polices signed ENVELOPES on DERO (the true capability), and
//   - DERO-NATIVE whispers carry no signer, so they still decode (the honest
//     residual).
//
// Dropping the residual would overclaim -- it would read as "everything on this
// chain is authenticated", the failure mode the armed/unarmed note in
// secureRecvCodec exists to prevent. Dropping the capability is the bug being
// fixed. Both are asserted.
//
// STRUCTURE. The guard drives the SHIPPED flagset in a child process
// (`msg recv -h`) through the harness in msgrecv_pin_flag_registered_test.go,
// so it measures the text a user is actually shown rather than a copy of it
// kept in a test. Nothing here names a symbol the fix adds, so the file
// compiles on the pre-fix tree and fails there by BEHAVIOUR.
//
// THE CONTROL IS THE POINT. A guard that looks for the absence of a sentence
// passes on any tree if the child never ran or printed nothing. So one control
// runs the SAME detector over the pre-fix blob's source and requires it to
// fire, another requires the detector to stay silent on a -pin help that never
// made the claim, and a third requires the usage output to be non-empty.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// preFixMsgRecvHelpBlob is `cmd/spore/main.go` immediately before this
// correction. LITERAL, never `HEAD:`, because `HEAD:` becomes the fixed tree
// the moment this file is committed and the control would then compare the fix
// to itself.
const preFixMsgRecvHelpBlob = "d35268c31f73158b3d9e39497753f25450b17049"

// stalePinClaim reports whether text tells the operator a pin does nothing on
// DERO. It is a real detector rather than a substring the guard could satisfy
// by accident: the controls below exercise it in both directions.
func stalePinClaim(text string) bool {
	lower := strings.ToLower(text)
	if strings.Contains(lower, "ignored on dero") {
		return true
	}
	// The same assertion in the words the discarded-pin branch used to emit.
	if strings.Contains(lower, "no pinned key can be enforced") {
		return true
	}
	// "carry no envelope signer" stated as a property of the CHAIN, with no
	// mention that it is only the native whisper, is the same overclaim softer.
	if strings.Contains(lower, "no envelope signer") &&
		!strings.Contains(lower, "native") {
		return true
	}
	return false
}

func preFixMainGoSource(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	root := filepath.Dir(filepath.Dir(wd))
	out, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixMsgRecvHelpBlob).Output()
	if err != nil {
		t.Fatalf("materialise pre-fix blob %s: %v -- without it this control "+
			"cannot measure, so it must fail rather than pass",
			preFixMsgRecvHelpBlob, err)
	}
	src := string(out)
	if len(src) < 20000 {
		t.Fatalf("the pre-fix blob came back at %d bytes, too small to be "+
			"main.go; a truncated blob would let the control pass for the "+
			"wrong reason", len(src))
	}
	if stalePinClaim(src) == false {
		t.Fatalf("the pinned blob %s does not contain the sentence this file "+
			"exists to remove, so it is the wrong blob and every arm below is "+
			"measuring nothing", preFixMsgRecvHelpBlob)
	}
	return src
}

// ------------------------------------------------------------------- guards --

func TestMsgRecvPinHelpDoesNotSayThePinIsIgnoredOnDero(t *testing.T) {
	if os.Getenv(pinFlagChildEnv) == "1" {
		return // the child body lives in msgrecv_pin_flag_registered_test.go
	}
	out := runMsgRecvChild(t, []string{"-h"})
	if stalePinClaim(out) {
		t.Fatalf("`msg recv -pin` help still tells the operator the pin does "+
			"nothing on DERO, the chain -chain defaults to, so the sender "+
			"authentication ed761f4 made reachable reads as unavailable and is "+
			"never armed\n--- usage the user is shown ---\n%s", out)
	}
}

func TestMsgRecvPinHelpStillStatesWhatAPinCannotCover(t *testing.T) {
	// The fix must not overclaim in the other direction. Removing the stale
	// sentence and saying nothing leaves a reader to assume a pin covers
	// everything on the chain, which is false: a DERO-native whisper carries no
	// signer at all.
	if os.Getenv(pinFlagChildEnv) == "1" {
		return
	}
	out := runMsgRecvChild(t, []string{"-h"})
	lower := strings.ToLower(out)
	pinAt := strings.Index(lower, "-pin")
	if pinAt < 0 {
		t.Fatalf("the usage output does not list -pin at all\n--- usage ---\n%s", out)
	}
	// Scope the residual/capability check to the -pin entry's own help text, so
	// a word appearing elsewhere in the usage block cannot satisfy it.
	pinHelp := lower[pinAt:]
	for _, want := range []string{"envelope", "native"} {
		if !strings.Contains(pinHelp, want) {
			t.Fatalf("the -pin help no longer mentions %q, so the honest "+
				"residual (or the capability) is gone and a reader is left to "+
				"guess the scope of a pin on this chain\n--- usage ---\n%s",
				want, out)
		}
	}
}

// ---------------------------------------------------------------- controls --

func TestControlTheHelpDetectorFiresOnThePreFixText(t *testing.T) {
	// THE arm that makes the guard above non-vacuous. If the detector cannot
	// see the pre-fix sentence, the guard would pass on a tree that ships it.
	if os.Getenv(pinFlagChildEnv) == "1" {
		return
	}
	if !stalePinClaim(preFixMainGoSource(t)) {
		t.Fatalf("the detector does not recognise the pre-fix help text, so " +
			"the guard cannot distinguish a corrected help from an unread one")
	}
}

// pinHelpRegistration returns just the STRING ARGUMENT of a `fs.Var(&pins,
// "pin", ...)` registration, by walking to the closing paren.
//
// MEASURED 2026-12-10, this helper exists because the first draft of the
// mailbox control below ran the detector over the WHOLE of mailboxcmd.go and
// fired on a COMMENT there (line 989 explains the old "IGNORED on dero" wording
// it replaced). A control that reads prose about a sentence instead of the
// sentence itself is measuring the wrong artifact, and it would have failed on
// a correct tree. The registration's own help string is what a user is shown,
// so that is what gets measured.
func pinHelpRegistration(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read %s from the package directory: %v", path, err)
	}
	src := string(raw)
	marker := `fs.Var(&pins, "pin",`
	start := strings.Index(src, marker)
	if start < 0 {
		t.Fatalf("%s registers no -pin via fs.Var(&pins, \"pin\", ...), so this "+
			"control has nothing to measure", path)
	}
	depth := 0
	for i := start; i < len(src); i++ {
		switch src[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return src[start : i+1]
			}
		}
	}
	t.Fatalf("the -pin registration in %s never closes; cannot scope the "+
		"control to its help text", path)
	return ""
}

func TestControlTheHelpDetectorStaysSilentOnTheMailboxPinText(t *testing.T) {
	// An opposite control: `mailbox run`/`host` register -pin with text that
	// never made this claim. If the detector fires on THAT registration, it is
	// not measuring the msg recv sentence and every arm above is worthless.
	if os.Getenv(pinFlagChildEnv) == "1" {
		return
	}
	help := pinHelpRegistration(t, "mailboxcmd.go")
	if !strings.Contains(help, "pin a sender") {
		t.Fatalf("the extracted registration is not the -pin help text, so this "+
			"control is measuring something else entirely: %q", help)
	}
	if stalePinClaim(help) {
		t.Fatalf("the detector fires on the mailbox -pin help, which does not "+
			"claim a pin is ignored on DERO: the guard is not measuring the "+
			"msg recv sentence\n--- text measured ---\n%s", help)
	}
}

func TestControlTheChildPrintsUsageAtAll(t *testing.T) {
	// Silence would make every arm above pass for the wrong reason.
	if os.Getenv(pinFlagChildEnv) == "1" {
		return
	}
	out := runMsgRecvChild(t, []string{"-h"})
	if strings.TrimSpace(out) == "" {
		t.Fatal("`msg recv -h` printed nothing: the help guards would pass " +
			"vacuously because the child never reached the flag printer")
	}
	if !strings.Contains(out, "-pin") {
		t.Fatalf("the usage output does not list -pin at all, so the guards "+
			"above are reading text that cannot contain the sentence they "+
			"look for\n--- usage ---\n%s", out)
	}
}
