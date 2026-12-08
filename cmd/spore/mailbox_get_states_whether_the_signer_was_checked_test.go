// `mailbox get` could not say whether the signature it printed was CHECKED.
//
// THE DEFECT. `printMessage` renders "signed by <key>" for a signature the
// codec verified at delivery. That is a claim about the ENVELOPE. Whether the
// key was also checked AGAINST A PIN is a property of the MAILBOX DIRECTORY --
// `secure.Codec.Pin`'s own contract is that an UNARMED list accepts ANY
// validly-signed envelope. So the same sentence means two opposite things:
//
//     armed mailbox    "signed by X"  ->  X is on your allowlist; enforcement passed
//     unarmed mailbox  "signed by X"  ->  nobody checked; this is ATTRIBUTION only
//
// `mailbox list` was taught to answer this (reportArmState) and `mailbox get`
// was not, so the PER-RECORD answer -- which this file's own comment designates
// as the surface that states attribution per record -- left the operator unable
// to tell which of the two they were reading.
//
// MEASURED 2026-12-10 on DESKTOP-V52NF2O, driving the binary built from HEAD
// ac7968b9, two mailbox dirs holding the SAME signed record and differing ONLY
// in whether pins.json exists:
//
//     mailbox get -dir <no pins.json>             ->  "signed by abab...ab"
//     mailbox get -dir <{"pins":["0000...01"]}>   ->  "signed by abab...ab"
//
// Byte-identical (three lines each, differing in nothing).
//
// WHAT IS ASSERTED
//     PREMISE
//         * a mailbox with no pins.json still prints the record and its signer,
//           so the arms below are not comparing two failures
//     GUARD (each fails on the behaviour described above)
//         * the ARMED and UNARMED renders of one signed record DIFFER
//         * the armed render names "ARMED" and states the key count
//         * a pins.json that arms nothing renders "NOT ARMED" on this surface
//           too, since the same file decides both
//     CONTROL / OVER-REACH
//         * absence of pins.json stays SILENT -- the documented un-pinned
//           default, and the reason `mailbox list`'s byte-exact controls still
//           pass -- so an unarmed get is unchanged and still shows "signed by"
//         * an UNSIGNED record does not acquire an arm-state claim it cannot
//           support; its "unsigned:" sentence stays and no ARMED line appears
//     BY VALUE
//         * the pinned pre-fix blob ac7968b9's `mailboxGet` body must contain
//           the printMessage call and NO reportArmState. If a re-point makes the
//           control read fixed code, it goes red instead of passing vacuously.

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// : `git rev-parse HEAD:cmd/spore/mailboxcmd.go` before this fix.
const getArmPreFixBlob = "ac7968b9cc71b2b7b5a8df54c8c568c31bfed64a"

// : A 32-byte Ed25519 public key in the only shape mailbox.encodeSigPub emits.
const getArmSignedKey = "abababababababababababababababababababababababababababababababab"

// : A DIFFERENT key, used as the pin, so the record's signer is NOT the pinned
// : one. The fix is about reporting that a pin EXISTS and is armed -- not about
// : claiming this particular message passed it -- so the two must not be equal.
const getArmPinnedKey = "0000000000000000000000000000000000000000000000000000000000000001"

// getArmMailboxDir writes a real message log holding one record, and pins.json
// with exactly pinsBody when pinsBody is non-empty.
//
// The log line is legacy plaintext JSON, which MessageLog.readAll accepts
// (log.go), so no codec needs to run for this fixture: the signer VALUE is
// stored, which is precisely the state the renderer reads.
func getArmMailboxDir(t *testing.T, sigPub, pinsBody string) string {
	t.Helper()
	dir := t.TempDir()
	sigField := ""
	if sigPub != "" {
		sigField = `,"sender_sig_pub":"` + sigPub + `"`
	}
	line := `{"kind":"text","txid":"probe-record","text":"who sent this?",` +
		`"received_at":1765000000` + sigField + "}\n"
	if err := os.WriteFile(filepath.Join(dir, "messages.log"), []byte(line), 0o600); err != nil {
		t.Fatalf("write messages.log: %v", err)
	}
	if pinsBody != "" {
		if err := os.WriteFile(filepath.Join(dir, "pins.json"), []byte(pinsBody), 0o600); err != nil {
			t.Fatalf("write pins.json: %v", err)
		}
	}
	return dir
}

// runMailboxGet drives the SHIPPED mailboxGet over a record that EXISTS, which
// is the path that never calls os.Exit, so it can run in-process.
func runMailboxGet(t *testing.T, dir string) string {
	t.Helper()
	return captureApprovalTestOutput(t, func() {
		mailboxGet([]string{"-dir", dir, "probe-record"})
	})
}

// ---------------------------------------------------------------------------
// PREMISE
// ---------------------------------------------------------------------------

func TestPremiseTheUnarmedGetStillRendersTheRecordAndItsSigner(t *testing.T) {
	out := runMailboxGet(t, getArmMailboxDir(t, getArmSignedKey, ""))

	if !strings.Contains(out, "signed by "+getArmSignedKey) {
		t.Fatalf("an unarmed get no longer prints the verified signer, so the "+
			"arms below would be comparing failures rather than renderings:\n%s", out)
	}
	if !strings.Contains(out, "who sent this?") {
		t.Fatalf("the record body was not rendered:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// GUARD
// ---------------------------------------------------------------------------

// TestAnArmedMailboxDoesNotRenderTheSameGet is the pin.
func TestAnArmedMailboxDoesNotRenderTheSameGet(t *testing.T) {
	unarmed := runMailboxGet(t, getArmMailboxDir(t, getArmSignedKey, ""))
	armed := runMailboxGet(t, getArmMailboxDir(t, getArmSignedKey,
		`{"pins":["`+getArmPinnedKey+`"]}`))

	if armed == unarmed {
		t.Fatalf("an ARMED mailbox and an unarmed one render the SAME `mailbox "+
			"get` output for one signed record: %q.\n"+
			"\"signed by <key>\" then means \"enforcement passed\" in one "+
			"directory and \"nobody checked\" in the other, and this command "+
			"cannot tell the operator which.", unarmed)
	}
	if !strings.Contains(armed, "ARMED") {
		t.Fatalf("the armed render does not say ARMED:\n%s", armed)
	}
	if !strings.Contains(armed, "1 key(s)") {
		t.Fatalf("the armed render does not state how many keys are armed, so "+
			"an operator cannot check the claim against their file:\n%s", armed)
	}
}

// TestAGetReportsAPinFileThatArmsNothing is the same file deciding both
// surfaces: a malformed allowlist arms NOTHING, and this command must not let
// its presence read as a working trust anchor.
func TestAGetReportsAPinFileThatArmsNothing(t *testing.T) {
	out := runMailboxGet(t, getArmMailboxDir(t, getArmSignedKey,
		`{"pin":["`+getArmPinnedKey+`"]}`))

	if !strings.Contains(out, "NOT ARMED") {
		t.Fatalf("a pins.json that arms nothing was not reported as NOT ARMED "+
			"by `mailbox get`, so it reads like a trust anchor that works:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// CONTROL / OVER-REACH
// ---------------------------------------------------------------------------

// TestControlAnAbsentPinsFileKeepsTheGetByteIdentical pins the OTHER direction:
// absence is the documented un-pinned default, `mailbox run`/`host` already
// announce it at start-up, and `mailbox list`'s controls require an unarmed
// directory to stay silent. A fix that printed a NOT ARMED banner here would
// pass the guard above and break every one of them.
func TestControlAnAbsentPinsFileKeepsTheGetByteIdentical(t *testing.T) {
	out := runMailboxGet(t, getArmMailboxDir(t, getArmSignedKey, ""))

	if strings.Contains(out, "sender pin list") {
		t.Fatalf("an unarmed get now carries an arm-state line; absence of "+
			"pins.json is the documented un-pinned default and must stay "+
			"silent here as it does in `mailbox list`:\n%s", out)
	}
	if !strings.Contains(out, "signed by "+getArmSignedKey) {
		t.Fatalf("the signer line was displaced rather than left alone:\n%s", out)
	}
}

// TestControlAnUnsignedRecordAcquiresNoArmClaim is the over-reach control: the
// record carries no signature at all, so neither arming state can vouch for it.
// The "unsigned:" sentence must survive and no signer claim may attach to it.
//
// THE ASSERTION IS ON THE RECORD'S OWN LINE, NOT ON THE WHOLE OUTPUT. The armed
// banner legitimately contains the words "signed by" ("mail signed by any
// other key will not decode"), so a whole-output substring check here failed
// against a CORRECT fix -- my first draft did exactly that. What must not exist
// is a signer line for THIS record, so the check reads the indented line that
// printMessage emits.
func TestControlAnUnsignedRecordAcquiresNoArmClaim(t *testing.T) {
	out := runMailboxGet(t, getArmMailboxDir(t, "", `{"pins":["`+getArmPinnedKey+`"]}`))

	if !strings.Contains(out, "unsigned:") {
		t.Fatalf("an unsigned record lost its own sentence:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "    signed by ") {
			t.Fatalf("an unsigned record rendered with a signer line:\n%s", out)
		}
	}
}

// ---------------------------------------------------------------------------
// BY VALUE
// ---------------------------------------------------------------------------

// mailboxGetBodyAt extracts the mailboxGet function text from a committed
// revision of mailboxcmd.go. A main package cannot be exec'd like the library
// blobs other pins use, so this control asserts on the committed BYTES -- the
// same idiom as TestControlThePreFixMailboxListHadNoArmReport.
func mailboxGetBodyAt(t *testing.T, blob string) string {
	t.Helper()
	out, err := exec.Command("git", "cat-file", "-p", blob).Output()
	if err != nil {
		t.Skipf("cannot read blob %s (%v); run from a git checkout", blob, err)
	}
	text := string(out)
	start := strings.Index(text, "func mailboxGet(")
	if start < 0 {
		t.Fatalf("blob %s holds no mailboxGet; it is not mailboxcmd.go", blob)
	}
	rest := text[start:]
	if end := strings.Index(rest, "\nfunc "); end >= 0 {
		return rest[:end]
	}
	return rest
}

func TestControlThePreFixGetStatedNoArmState(t *testing.T) {
	body := mailboxGetBodyAt(t, getArmPreFixBlob)

	// The control must read the defect-bearing revision, not a fixed one.
	if strings.Contains(body, "reportArmState") {
		t.Fatalf("blob %s already reports arm state from mailboxGet, so this "+
			"control is measuring fixed code. Re-point it at a revision before "+
			"the fix.", getArmPreFixBlob)
	}
	// ...while still being the function this change edits.
	if !strings.Contains(body, "printMessage") {
		t.Fatalf("blob %s does not call printMessage from mailboxGet; it is "+
			"not the function this change edits.", getArmPreFixBlob)
	}
}

// TestControlTheCurrentGetReportsArmState is the other half: without it the
// control above would pass on a tree where the fix had been reverted.
func TestControlTheCurrentGetReportsArmState(t *testing.T) {
	src, err := os.ReadFile("mailboxcmd.go")
	if err != nil {
		t.Fatalf("read mailboxcmd.go: %v", err)
	}
	text := string(src)
	start := strings.Index(text, "func mailboxGet(")
	if start < 0 {
		t.Fatal("mailboxGet not found in the working tree")
	}
	rest := text[start:]
	if end := strings.Index(rest, "\nfunc "); end >= 0 {
		rest = rest[:end]
	}
	if !strings.Contains(rest, "reportArmState") {
		t.Fatal("the working tree's mailboxGet does not report arm state, so " +
			"the guard above would pass against the pre-fix behaviour")
	}
}
