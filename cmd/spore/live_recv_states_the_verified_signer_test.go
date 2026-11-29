package main

// BAR 2's USER-VISIBLE HALF WAS THE ONE HALF NOTHING PINNED.
//
// THE STATE, MEASURED 2026-12-08 AT HEAD a653a94 ON A CLEAN TREE
// -------------------------------------------------------------
// Bar 2 was "sender authentication is FALSE -- no sender authentication exists".
// a653a94 moved it: internal/secure.Codec.unwrapSender verifies the sender's
// Ed25519 signature over a transcript binding our own key, refuses unpinned
// senders once any key is pinned, and returns the signing key; whisper.RecvChain
// now prefers the sender-aware decode and carries that key in Msg.SenderSigPub;
// and the live receive path prints it through signerTag().
//
// That last step is the one a user can see, and it is the one with nothing
// behind it:
//
//     grep -rn "signerTag" --include=*_test.go .     ->  0 matches
//
// So the sentence "a recipient can tell an authenticated message from an
// unattributed one" was true and unguarded. Delete signerTag from any of the four
// printf calls, or make it return "" for an empty key, and every test in this
// repository still passes while the user-visible half of bar 2 silently reverts
// to exactly the pre-a653a94 behaviour. A claim only moves a bar when a test
// fails without it, so this file makes it fail.
//
// WHAT THE PRE-FIX TREE ACTUALLY PRINTED (blob 1ed90bf1, 64,434 B)
// ----------------------------------------------------------------
//     fmt.Printf("whisper %s: %s\n", shortTx(m.TXID), m.Text)
//     fmt.Printf("whisper %s: long-message pointer (cid %s)\n", ...)
//     fmt.Printf("msg %s: %s\n", shortTx(m.TXID), m.Text)
//     fmt.Printf("msg %s: long-pointer (cid %x)\n", ...)
//
// Four text print sites, zero attribution. A signed message and an injected one
// rendered IDENTICALLY. HEAD has the same four sites, all four tagged.
//
// WHY THE CONTROL READS SOURCE TEXT AND NOT THE COMPILED FUNCTION
// ---------------------------------------------------------------
// This repository has already recorded the trap: a guard naming a symbol that
// does not exist pre-fix cannot COMPILE against the pre-fix tree, and a control
// that fails to build has failed by ABSENCE rather than by value. So guard and
// control share ONE instrument that counts attribution in source text, and that
// instrument returns a different number on the two trees rather than failing to
// run on one of them.
//
// WHAT THIS FILE DOES NOT CLAIM
// -----------------------------
// It does not claim the signature check itself is correct -- that is
// internal/secure's business and has its own pins. It does not claim the display
// is collision-proof: signerTag shows 8 bytes, so two keys could share a render
// after a 2^64 search, which is a display property and not a bar. And it does not
// claim an unsigned message is refused -- an unpinned sender's mail still arrives,
// labelled. Attribution is not an allowlist, and this file pins the LABEL.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// preFixMainGo is cmd/spore/main.go at a653a94^, before signerTag existed.
//
// A LITERAL blob id, never `HEAD:` -- that becomes the fix the moment this is
// committed -- and never a computed one, which moves whenever the file is
// touched.
const preFixMainGo = "1ed90bf151aded70dfcffcd18644dcca7b7202bc"

// liveTextPrintSites counts the fmt.Printf calls that print a received message's
// text. Both msg and whisper paths, short and pointer form.
//
// MEASURED: 4 at HEAD and 4 pre-fix, so the population is stable across the
// change and only the ATTRIBUTION column differs.
func liveTextPrintSites(src string) []string {
	var out []string
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "fmt.Printf(") {
			continue
		}
		if !strings.Contains(trimmed, `"msg %s`) && !strings.Contains(trimmed, `"whisper %s`) {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

// attributedSites counts those of the text print sites that actually render the
// verified signer. This is THE predicate: guard and control both use it.
func attributedSites(src string) (total int, tagged int) {
	sites := liveTextPrintSites(src)
	for _, s := range sites {
		if strings.Contains(s, "signerTag(") {
			tagged++
		}
	}
	return len(sites), tagged
}

func readMainGo(t *testing.T) string {
	t.Helper()
	// A TEST'S CWD IS THE PACKAGE DIRECTORY, which is the trap this arm hit on
	// its first run: the path was written cmd/spore/main.go, so it resolved to
	// cmd/spore/cmd/spore/main.go and two arms failed with "cannot find the
	// path" -- an instrument error that reads exactly like a missing file. The
	// repo's own repoRoot() helper confirms the cwd by walking up two levels, so
	// the source sits at ./main.go from here.
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go from %s: %v", mustGetwd(t), err)
	}
	src := string(b)
	if !strings.Contains(src, "func signerTag") {
		t.Fatalf("the file read from %s does not define signerTag, so this arm is "+
			"looking at the wrong file and would fail for the wrong reason", mustGetwd(t))
	}
	return src
}

func mustGetwd(t *testing.T) string {
	t.Helper()
	d, err := os.Getwd()
	if err != nil {
		return "<getwd failed>"
	}
	return d
}

func readPreFixMainGo(t *testing.T) string {
	t.Helper()
	// repoRoot walks up from the package directory, which is the test's cwd.
	root, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	root = filepath.Dir(filepath.Dir(root))
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", preFixMainGo).Output()
	if err != nil {
		t.Fatalf("materialise pre-fix blob %s: %v -- without it this control cannot "+
			"measure, so it must fail rather than pass", preFixMainGo, err)
	}
	src := string(out)
	if len(src) < 20000 {
		t.Fatalf("the pre-fix blob came back at %d bytes, too small to be main.go; a "+
			"truncated blob would let the control pass for the wrong reason", len(src))
	}
	if strings.Contains(src, "func signerTag") {
		t.Fatal("the pinned blob already defines signerTag, so this control is " +
			"measuring the fixed tree and proves nothing")
	}
	return src
}

// ------------------------------------------------------------------ the facts

func TestEveryLiveMessagePrintCarriesTheVerifiedSigner(t *testing.T) {
	total, tagged := attributedSites(readMainGo(t))
	if total == 0 {
		t.Fatal("found no msg/whisper print sites at all, so this arm would pass " +
			"while measuring nothing")
	}
	if tagged != total {
		t.Fatalf("%d of %d live message prints carry no attribution; an unlabelled "+
			"one renders an authenticated message and an injected one identically, "+
			"which is the exact defect bar 2 exists to close", total-tagged, total)
	}
}

func TestAnUnsignedMessageIsLabelledAndNeverSilent(t *testing.T) {
	// Silence would read as "nothing to report" instead of "nobody vouched for
	// this". Both unsigned shapes must SAY so, and neither may claim a signer.
	if got := signerTag(nil); !strings.Contains(got, "UNSIGNED") {
		t.Fatalf("an empty signer rendered as %q; an unsigned message must be "+
			"labelled, never left blank", got)
	}
	short := []byte{1, 2, 3}
	got := signerTag(short)
	if !strings.Contains(got, "UNSIGNED") {
		t.Fatalf("a %d-byte signer rendered as %q; a value no producer can emit "+
			"must never be presented as signed", len(short), got)
	}
	if !strings.Contains(got, fmt.Sprint(len(short))) {
		t.Fatalf("the malformed label %q does not name the length it saw, so a "+
			"reader cannot tell a truncated key from a random string", got)
	}
}

func TestAVerifiedSignerIsShownAsASignedParentKey(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	got := signerTag(key)
	if !strings.Contains(got, "signed by") {
		t.Fatalf("a 32-byte verified key rendered as %q; the one shape the producer "+
			"can emit must be presented as signed", got)
	}
	if strings.Contains(got, "UNSIGNED") {
		t.Fatalf("a 32-byte verified key rendered as %q, which disowns the "+
			"signature the codec already checked", got)
	}
	// The prefix shown must come from the real key, not a placeholder.
	if !strings.Contains(got, "0001020304050607") {
		t.Fatalf("the rendered prefix %q is not the first 8 bytes of the key, so "+
			"the display is not derived from what was verified", got)
	}
	if strings.Contains(got, "08090a0b") {
		t.Fatalf("the render spilled past its documented 8-byte prefix: %q", got)
	}
}

// ----------------------------------------------------------------- the control

func TestControlThePreFixTreeAttributedNothing(t *testing.T) {
	// THE NEGATIVE CONTROL. Same instrument, same population, different answer.
	//
	// It fails by VALUE on the pre-fix source: 4 sites found, 0 tagged. If the
	// instrument reported 0 sites instead, or errored, this control would be
	// reporting the absence of a symbol rather than the absence of a behaviour.
	total, tagged := attributedSites(readPreFixMainGo(t))
	if total != 4 {
		t.Fatalf("the pre-fix tree has %d msg/whisper print sites, not the 4 this "+
			"control was written against; the population moved, so the comparison "+
			"to HEAD's count is no longer like-for-like", total)
	}
	if tagged != 0 {
		t.Fatalf("the pre-fix tree already attributed %d of %d sites, so a653a94 "+
			"did not make the attribution, and this whole file is measuring "+
			"something other than the claimed change", tagged, total)
	}

	// And the shipping tree must differ in exactly that column, so the control
	// and the guard cannot both be satisfied by the same number.
	headTotal, headTagged := attributedSites(readMainGo(t))
	if headTotal != total {
		t.Fatalf("the population differs between trees (%d pre-fix, %d at HEAD); "+
			"the attribution column cannot be compared across a changed denominator",
			total, headTotal)
	}
	if headTagged == tagged {
		t.Fatalf("both trees attribute %d sites, so nothing changed in the column "+
			"this file exists to measure", headTagged)
	}
}
