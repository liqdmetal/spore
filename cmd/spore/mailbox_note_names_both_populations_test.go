package main

// ONE AGGREGATE SENTENCE ASSERTED A POPULATION IT NEVER INSPECTED.
//
// `unattributedDeliveryNote` says how much of a mailbox list carries no verified
// signer. Behind ONE counter sit two shapes whose remedies are OPPOSITE, and the
// per-record renderer (`printMessage`) already gives them separate sentences:
//
//   NoEnvelope=true   a DERO native whisper. The wallet encrypts to the
//                     recipient itself, so there is no envelope, no signer can
//                     exist, and no pin could ever cover it. The chain's own
//                     format; nothing to act on.
//   NoEnvelope=false  an unsigned payload on a public chain. Nobody could vouch
//                     for it, which is what an injection attempt looks like.
//
// MEASURED 2026-12-22 by driving the real `attributionTally` and the real
// `unattributedDeliveryNote`: an inbox whose ONLY unattributed row was a
// public-chain injection still printed
//
//   "(on DERO a native whisper carries no envelope signer at all, which is
//    THIS SHAPE; `mailbox get` states attribution per record)"
//
// so an EVM or Solana operator was told their mail was a DERO native whisper.
//
// THE SECOND HALF IS THE SAME COLLISION ONE COUNTER OVER. `sanitize()` sets
// SignerWithheld and THEN blanks SenderSigPub, so the honest shape is an empty
// key beside a true flag. A record holding BOTH a retained key value and the
// flag cannot come from that producer and is MALFORMED -- `printMessage` says
// exactly that for the same bytes -- yet it counted as `withheld`, where the
// note told the operator it "was authenticated at delivery". A verification that
// no producer can have performed, published as a fact.
//
// WHY THE REPAIR IS A REWORDING AND NOT A NEW COUNTER. Splitting the tally into
// five counters would be the cleaner shape, and it was tried first: it changed
// the ARITY of `attributionTally` and `unattributedDeliveryNote`, which broke two
// pre-fix overlay controls elsewhere in this package that compile the CURRENT
// test files against a PINNED OLD mailboxcmd.go. Those controls then failed at
// COMPILE time and reported "the fix is not load-bearing" while having read
// nothing -- the vacuous-control trap. A sentence that names both populations
// cannot mislead, and it leaves every existing signature intact.
//
// WHAT THIS PIN DOES NOT CLAIM: it does not separate the populations in the
// count, and it does not fix `mailbox get`, which was already correct per
// record. It pins only that the aggregate stops asserting one cause.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// The pre-fix blob, pinned as a LITERAL: "HEAD:" would become the fix the moment
// this lands.
const attribNotePreFixBlob = "39472c20f24b33c87a65be60b69e987b4bcd3a6f"

// The two fragments the pre-fix note asserted unconditionally.
//
// EACH IS CONTAINED WITHIN A SINGLE STRING LITERAL IN THE BLOB, and that is not
// fussiness: the pre-fix source splits its sentences across `+` continuations, so
// the phrase a reader sees on screen ("were authenticated at delivery") spans two
// literals and does not occur contiguously in the file. My first draft pinned
// that rendered phrase and the blob check reported the blob was not the pre-fix
// source -- a control dying of its own typo.
const preFixDeroClaim = "which is this shape;"
const preFixWithheldClaim = "delivery and are NOT part of the count above"

// preFixUnattributedNote is the pre-fix function, copied from the pinned blob
// above (see the fragment assertions in TestThePinIsThePreFixSource). It is
// reproduced here rather than loaded from the blob so this control costs no child
// process and cannot be disabled by an overlay.
func preFixUnattributedNote(unattributed, withheld int) string {
	var b strings.Builder
	if unattributed > 0 {
		fmt.Fprintf(&b, "%d of the message(s) above %s NO verified signer: this "+
			"inbox cannot say who sent %s, and sender pinning can never cover %s "+
			"(a pin polices signed envelopes, so it has no signer to check here).\n",
			unattributed, plural(unattributed, "carries", "carry"),
			plural(unattributed, "it", "them"), plural(unattributed, "it", "them"))
		fmt.Fprintf(&b, "(on DERO a native whisper carries no envelope signer at "+
			"all, which is this shape; `mailbox get` states attribution per record)\n")
	}
	if withheld > 0 {
		fmt.Fprintf(&b, "%d further message(s) %s signed, and this mailbox %s the "+
			"signer withheld by its -privacy policy: %s were authenticated at "+
			"delivery and are NOT part of the count above.\n",
			withheld, plural(withheld, "was", "were"),
			plural(withheld, "keeps", "keep"),
			plural(withheld, "they", "they"))
	}
	return b.String()
}

// findRepoRoot walks up from the test's working directory to the go.mod.
func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("no go.mod above %s", dir)
	return ""
}

func gitBlob(t *testing.T, sha string) string {
	t.Helper()
	root := findRepoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", sha).Output()
	if err != nil {
		t.Fatalf("cannot read pinned blob %s: %v", sha, err)
	}
	return string(out)
}

// TestThePinIsThePreFixSource proves the control below is measuring the tree's
// own history rather than a sentence this file invented.
func TestThePinIsThePreFixSource(t *testing.T) {
	src := gitBlob(t, attribNotePreFixBlob)
	for _, want := range []string{preFixDeroClaim, preFixWithheldClaim} {
		if !strings.Contains(src, want) {
			t.Fatalf("pinned blob %s does not contain %q, so it is not the pre-fix "+
				"source this control claims to measure", attribNotePreFixBlob, want)
		}
	}
	// And it must LACK the repair, or the blob is not pre-fix at all.
	for _, gone := range []string{"EITHER this chain's own", "signed but de-identified"} {
		if strings.Contains(src, gone) {
			t.Fatalf("pinned blob %s already contains %q, so it postdates the repair "+
				"and the control measures nothing", attribNotePreFixBlob, gone)
		}
	}
}

// TestControlThePreFixNoteAssertedOnePopulation is the negative arm: BY VALUE,
// on the same inputs, the pre-fix sentence must make each claim the repair
// removes.
func TestControlThePreFixNoteAssertedOnePopulation(t *testing.T) {
	// An inbox with unattributed rows and no withheld ones.
	signerless := preFixUnattributedNote(1, 0)
	if !strings.Contains(signerless, preFixDeroClaim) {
		t.Fatalf("the pre-fix note did not assert the DERO shape, so this control "+
			"is not measuring the defect:\n%s", signerless)
	}
	// A row that is genuinely malformed (key retained beside the flag).
	malformed := preFixUnattributedNote(0, 1)
	if !strings.Contains(malformed, preFixWithheldClaim) {
		t.Fatalf("the pre-fix note did not assert delivery-time authentication, so "+
			"this control is not measuring the second defect:\n%s", malformed)
	}
}

// TestTheNoteNoLongerAssertsOnePopulation is the guard: on the SAME inputs the
// pre-fix sentence got wrong, the shipped note must no longer pick a side.
func TestTheNoteNoLongerAssertsOnePopulation(t *testing.T) {
	// An inbox with signer-less rows and none withheld.
	got := unattributedDeliveryNote(1, 0)
	if strings.Contains(got, preFixDeroClaim) {
		t.Fatalf("the note still asserts a single shape for signer-less rows, so an "+
			"EVM/Solana inbox holding only injected payloads is told its mail is a "+
			"DERO native whisper:\n%s", got)
	}
	// It must still do the job it was written for: state the count, name what is
	// missing, and say a pin cannot cover it.
	for _, want := range []string{
		"1 of the message(s) above",
		"NO verified signer",
		"sender pinning can never cover",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("the note dropped %q, which is the job it exists to do:\n%s",
				want, got)
		}
	}
	// And it must now say BOTH causes are possible, because the tally cannot
	// separate them.
	if !strings.Contains(got, "EITHER") {
		t.Fatalf("the note does not say a signer-less row has two possible causes:\n%s", got)
	}
	for _, both := range []string{"native format", "injected"} {
		if !strings.Contains(got, both) {
			t.Fatalf("the note names only one of the two causes (missing %q):\n%s",
				both, got)
		}
	}
}

// TestTheWithheldClauseNoLongerClaimsVerification is the second guard.
//
// The clause used to read "they were authenticated at delivery", which is FALSE
// for a record that retains a key value beside the flag — a shape sanitize()
// cannot produce, and one `printMessage` calls "malformed" for the same bytes.
func TestTheWithheldClauseNoLongerClaimsVerification(t *testing.T) {
	got := unattributedDeliveryNote(0, 1)
	if strings.Contains(got, preFixWithheldClaim) {
		t.Fatalf("the withheld clause still claims delivery-time authentication "+
			"outright, which is false for a malformed record:\n%s", got)
	}
	if !strings.Contains(got, "withheld") {
		t.Fatalf("the clause no longer says the signer was withheld:\n%s", got)
	}
	// The honest case must keep its meaning: a withheld signer was verified
	// first, and is NOT part of the unattributed count.
	for _, want := range []string{"verified at delivery", "NOT part of the count above"} {
		if !strings.Contains(got, want) {
			t.Fatalf("the withheld clause dropped %q:\n%s", want, got)
		}
	}
	// And the malformed shape must be NAMED rather than silently in-bucket.
	if !strings.Contains(got, "malformed") {
		t.Fatalf("the withheld clause does not mention the malformed record that "+
			"shares its counter:\n%s", got)
	}
}

// TestACleanInboxStaysSilent is the counter-arm: the repair must not turn a
// fully signed inbox into a warning.
func TestACleanInboxStaysSilent(t *testing.T) {
	if note := unattributedDeliveryNote(0, 0); note != "" {
		t.Fatalf("a fully signed inbox produced a note:\n%s", note)
	}
}

// TestBothPopulationsActuallyShareOneCounter pins the PREMISE the rewording
// rests on, so the note cannot be quietly widened later if the tally is split.
func TestBothPopulationsActuallyShareOneCounter(t *testing.T) {
	injected := []mailbox.Message{{TxID: "inj", SenderSigPub: ""}}
	native := []mailbox.Message{{TxID: "nat", NoEnvelope: true}}

	_, _, unInjected := attributionTally(injected)
	_, _, unNative := attributionTally(native)
	if unInjected != 1 || unNative != 1 {
		t.Fatalf("premise broken: injected=%d native=%d unattributed, want 1 and 1 "+
			"in the SAME counter; if the tally was split, this note's EITHER/OR "+
			"wording must be revisited rather than kept", unInjected, unNative)
	}
}

// TestThePreFixClaimIsAbsentFromTheShippedSource is the cheap structural arm: a
// future edit that reintroduces either fragment has to see this test.
//
// IT READS THE WORKING TREE, NOT `HEAD:`. My first draft asked git for
// `HEAD:cmd/spore/mailboxcmd.go` and failed while the fix was still uncommitted --
// HEAD is the PRE-FIX blob until this lands, so the arm was asserting that HEAD
// lacks HEAD's contents. That is the same "never pin the pre-fix subject to a
// moving ref" trap this repo already records.
func TestThePreFixClaimIsAbsentFromTheShippedSource(t *testing.T) {
	path := filepath.Join(findRepoRoot(t), "cmd", "spore", "mailboxcmd.go")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read the shipped source %s: %v", path, err)
	}
	src := string(body)
	// A premise: this really is the file with the note in it, so an empty or
	// wrong file cannot make the absences below vacuous.
	if !strings.Contains(src, "func unattributedDeliveryNote(") {
		t.Fatalf("read %s but it does not define unattributedDeliveryNote", path)
	}
	for _, gone := range []string{preFixDeroClaim, preFixWithheldClaim} {
		if strings.Contains(src, gone) {
			t.Fatalf("the shipped source carries the pre-fix fragment %q again", gone)
		}
	}
}

// PART_FOUR_APPENDS_HERE
