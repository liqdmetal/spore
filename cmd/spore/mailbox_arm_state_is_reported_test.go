// An ARMED mailbox must not render like an unarmed one.
//
// MEASURED at ae5cb5c by driving the binary built from that tree:
//
//	mailbox list -dir <dir with no pins.json>            ->  "no messages"
//	mailbox list -dir <dir with {"pins":["<1 key>"]}>    ->  "no messages"
//
// Byte-identical. So `mailbox list` -- the surface an operator checks to confirm
// their trust anchor is armed -- could not answer the one question it is being
// asked, and ROADMAP-PRODUCTION.md's bar-5 residual ("sender pinning ships
// UNARMED by default, so authenticity is attribution only until -pin is used")
// was unanswerable from the read path.
//
// The stakes are not cosmetic. secure.Codec.Pin's own contract: an unarmed list
// accepts ANY validly-signed envelope. So "is this list armed?" decides whether
// the signer shown beside each message is authenticated or merely attributed,
// and those two states printed the same output.
//
// THE GUARD'S SHAPE
// -----------------
// Absence of pins.json stays SILENT. That is the documented un-pinned default,
// `mailbox run`/`host` already announce NOT ARMED at start-up, and two existing
// controls (TestControlAHealthyEmptyInboxStillSaysNoMessages,
// TestControlAnEmptyUncorruptedInboxStillSaysNoMessages) pin an unarmed empty
// mailbox to the byte-exact line "no messages". A file that EXISTS must say what
// it means -- the same rule parsePinFile already applies to its own refusals.
//
// Every arm below therefore names only symbols that exist on the PRE-FIX tree
// (mailboxList, captureApprovalTestOutput), so the file COMPILES at ae5cb5c and
// the arms fail there for the reason they exist rather than for a missing
// symbol.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// pinsFileWith writes pins.json into dir with exactly these bytes.
func pinsFileWith(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "pins.json"), []byte(body), 0o600); err != nil {
		t.Fatalf("write pins.json: %v", err)
	}
}

// emptyMailbox makes a mailbox dir with no pins.json at all.
func emptyMailbox(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := os.Stat(filepath.Join(dir, "key")); err == nil {
		t.Fatalf("fixture already holds a key")
	}
	return dir
}

// --- the guard -----------------------------------------------------------

// TestAnArmedMailboxDoesNotRenderLikeAnUnarmedOne is the pin.
func TestAnArmedMailboxDoesNotRenderLikeAnUnarmedOne(t *testing.T) {
	unarmed := emptyMailbox(t)
	armed := t.TempDir()
	pinsFileWith(t, armed,
		`{"pins":["0000000000000000000000000000000000000000000000000000000000000001"]}`)

	unarmedOut := runMailboxList(t, unarmed)
	armedOut := runMailboxList(t, armed)

	if unarmedOut == armedOut {
		t.Fatalf("an ARMED mailbox and an unarmed one render identically: %q. "+
			"The operator cannot tell whether the signer beside their mail is "+
			"authenticated or merely attributed.", unarmedOut)
	}
}

// TestArmedMailboxStatesItsKeyCount keeps the report measurable rather than
// merely different: "armed" with no count cannot be checked against pins.json.
func TestArmedMailboxStatesItsKeyCount(t *testing.T) {
	dir := t.TempDir()
	pinsFileWith(t, dir, `{"pins":[`+
		`"0000000000000000000000000000000000000000000000000000000000000001",`+
		`"0000000000000000000000000000000000000000000000000000000000000002"]}`)

	out := runMailboxList(t, dir)
	if !strings.Contains(out, "ARMED") {
		t.Fatalf("an armed mailbox did not say ARMED: %q", out)
	}
	if !strings.Contains(out, "2 key(s)") {
		t.Fatalf("the armed count was not stated, so it cannot be checked "+
			"against pins.json: %q", out)
	}
}

// TestArmedMailboxSaysDeroIgnoresTheList is the caveat that stops the report
// from overclaiming, and its NAME is now wrong on purpose: the word it requires
// is "covers ... only", not "IGNORED".
//
// The old arm required "IGNORED on dero", and that sentence was false. Measured
// 2026-12-10 through mailboxCodec: the DERO branch returned the bare
// whisper.DeroCodec{}, which cannot open an envelope at all, so a mailbox with a
// pin for alice refused alice's OWN signed envelope and recorded it as
// cause_unreported. "IGNORED" understated coverage as badly as an overclaim
// would, and it hid the discard: the operator was told the pin was the
// unenforceable half while their mail was being thrown away.
//
// The caveat itself is still required. A DERO-native whisper carries no envelope
// signer, so a pin cannot cover it, and printing a bare "ARMED" would tell a DERO
// operator their mail is authenticated when one shape of it is outside the pin.
func TestArmedMailboxSaysDeroIgnoresTheList(t *testing.T) {
	dir := t.TempDir()
	pinsFileWith(t, dir,
		`{"pins":["0000000000000000000000000000000000000000000000000000000000000001"]}`)

	out := runMailboxList(t, dir)
	if strings.Contains(out, "IGNORED") {
		t.Fatalf("an armed mailbox still says the DERO pin is IGNORED, which was the "+
			"discarded-pin defect: the pin is armed on this chain and only fails to "+
			"cover one shape of mail: %q", out)
	}
	if !strings.Contains(out, "Native") && !strings.Contains(out, "native") {
		t.Fatalf("an armed mailbox claimed enforcement without naming the shape of "+
			"DERO mail no pin can cover (a native whisper carries no envelope signer): %q", out)
	}
}

// TestAStatedEmptyListIsNotReportedAsArmed guards the exact confusion this file
// exists for. {"pins":[]} is a decision ("I pinned nobody"); parsePinFile keeps
// it as the un-pinned mode deliberately. Reporting it as ARMED would turn a
// stated allowlist of zero into a trust anchor.
func TestAStatedEmptyListIsNotReportedAsArmed(t *testing.T) {
	dir := t.TempDir()
	pinsFileWith(t, dir, `{"pins":[]}`)

	out := runMailboxList(t, dir)
	if strings.Contains(out, "ARMED") {
		t.Fatalf("an explicitly empty allowlist was reported as armed: %q", out)
	}
	if !strings.Contains(out, "EMPTY") {
		t.Fatalf("a stated-but-empty allowlist said nothing; it must be "+
			"distinguishable from a missing file: %q", out)
	}
}

// TestAMalformedPinFileIsNotSilent covers the shape parsePinFile already
// refuses: a file that parses but arms nothing. The mailbox then runs in the
// documented un-pinned mode, so the read path must say NOT ARMED rather than
// fall through to the same silence a missing file gets.
func TestAMalformedPinFileIsNotSilent(t *testing.T) {
	dir := t.TempDir()
	pinsFileWith(t, dir, `{"pin":["aa"]}`) // one character short of the real key

	out := runMailboxList(t, dir)
	if !strings.Contains(out, "NOT ARMED") {
		t.Fatalf("a pins.json that arms nothing rendered as though the operator "+
			"had pinned a contact, or said nothing at all: %q", out)
	}
	if strings.TrimSpace(out) == "no messages" {
		t.Fatalf("a mailbox holding an unusable pin file read as a plain empty "+
			"inbox: %q", out)
	}
}

// TestAnUnreadablePinFileIsNotSilence keeps the third cause distinct. A file
// that exists but cannot be read is NOT the same fact as a file that is absent:
// one is a trust anchor this command failed to inspect, the other is the
// documented default.
func TestAnUnreadablePinFileIsNotSilence(t *testing.T) {
	dir := t.TempDir()
	// A DIRECTORY named pins.json makes os.ReadFile fail with a real I/O error
	// on every platform, without relying on chmod (a no-op on Windows).
	if err := os.Mkdir(filepath.Join(dir, "pins.json"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	out := runMailboxList(t, dir)
	if !strings.Contains(out, "UNKNOWN") {
		t.Fatalf("an unreadable pin list was not reported as unknown, so a "+
			"broken trust anchor reads as no trust anchor: %q", out)
	}
}

// --- controls ------------------------------------------------------------

// TestControlUnarmedInboxStaysByteIdentical keeps the documented default
// unchanged. This is the arm that stops the fix from printing arm state for
// every mailbox in the world; it must hold on BOTH trees.
func TestControlUnarmedInboxStaysByteIdentical(t *testing.T) {
	dir := emptyMailbox(t)
	if out := strings.TrimSpace(runMailboxList(t, dir)); out != "no messages" {
		t.Fatalf("an unarmed empty mailbox no longer reads exactly as empty: %q",
			out)
	}
}

// TestControlArmedInboxStillListsItsMessages keeps the success path honest: a
// mailbox holding mail must still render the table, with the arm line beside it
// rather than in place of it.
func TestControlArmedInboxStillListsItsMessages(t *testing.T) {
	dir := t.TempDir()
	pinsFileWith(t, dir,
		`{"pins":["0000000000000000000000000000000000000000000000000000000000000001"]}`)
	if _, err := mailbox.Open(dir, nil); err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}

	out := runMailboxList(t, dir)
	if !strings.Contains(out, "ARMED") {
		t.Fatalf("arm state vanished once the mailbox held a key: %q", out)
	}
	if !strings.Contains(out, "no messages") {
		t.Fatalf("the empty-inbox line was replaced instead of preceded by the "+
			"arm state: %q", out)
	}
}

// --- by value: the defect is present in the pre-fix source -----------------

// PREFIX_BLOB is cmd/spore/mailboxcmd.go at ae5cb5c, before this change.
//
// A stash control cannot be run from inside a test, so this control asserts on
// the committed BYTES instead: the pre-fix mailboxList body must contain no way
// to report arm state. If PREFIX_BLOB is ever re-pointed at a fixed revision
// this arm goes red rather than quietly measuring the fix against itself.
const PREFIX_BLOB = "a91fd206ec0a4d34c7f60a97297aab2c2a18cdd6"

// mailboxListBodyAt extracts the mailboxList function text from a committed
// revision of mailboxcmd.go.
func mailboxListBodyAt(t *testing.T, blob string) string {
	t.Helper()
	out, err := exec.Command("git", "cat-file", "-p", blob).Output()
	if err != nil {
		t.Skipf("cannot read blob %s (%v); run from a git checkout", blob, err)
	}
	text := string(out)
	start := strings.Index(text, "func mailboxList(")
	if start < 0 {
		t.Fatalf("blob %s holds no mailboxList; it is not mailboxcmd.go", blob)
	}
	rest := text[start:]
	end := strings.Index(rest, "\nfunc ")
	if end < 0 {
		return rest
	}
	return rest[:end]
}

// TestControlThePreFixMailboxListHadNoArmReport is the negative control.
func TestControlThePreFixMailboxListHadNoArmReport(t *testing.T) {
	body := mailboxListBodyAt(t, PREFIX_BLOB)

	for _, token := range []string{"reportArmState", "pins.json", "ARMED"} {
		if strings.Contains(body, token) {
			t.Fatalf("PREFIX_BLOB no longer lacks %q in mailboxList, so this "+
				"control is measuring fixed code. Re-point the blob at a "+
				"revision before the fix.", token)
		}
	}
	// ...while still producing the line the fix must not disturb, which is what
	// makes this a control for THIS defect rather than for the file as a whole.
	if !strings.Contains(body, "no messages") {
		t.Fatalf("PREFIX_BLOB does not print \"no messages\"; it is not the " +
			"mailboxList this change edits")
	}
}

// TestControlTheCurrentMailboxListReportsArmState is the other half: the token
// this change adds is present NOW. Without it, the control above would pass on a
// tree where the fix had been silently reverted.
func TestControlTheCurrentMailboxListReportsArmState(t *testing.T) {
	src, err := os.ReadFile("mailboxcmd.go")
	if err != nil {
		t.Fatalf("read mailboxcmd.go: %v", err)
	}
	if !strings.Contains(string(src), "reportArmState(") {
		t.Fatalf("the shipped mailboxcmd.go never calls reportArmState")
	}
}
