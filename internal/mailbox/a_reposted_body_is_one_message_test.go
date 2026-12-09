package mailbox

// A RE-POSTED BODY IS THE SAME MESSAGE, AND THE MAILBOX STORED IT TWICE.
//
// Roadmap P0-3 states the requirement in the product's own words: "the mailbox
// must not hand out the same message twice" and calls a violation a "delivery
// integrity bug, not an edge case". This file pins the axis that was still open
// after the Solana seq-keyed dedup fix, which covered one chain's repeated scan
// of ONE txid and therefore never saw this case at all.
//
// A long message arrives in two pieces: a ciphertext BODY (named by its sha256
// CID) and a tiny POINTER-WHISPER posted on a chain (named by the chain txid).
// One body can be referenced by more than one pointer -- a sender whose post
// looked stuck re-posts it, a relay re-announces it, a reorg surfaces it again
// -- and every scanner that sees both sees two txids for one body.
//
// `Deliver` -> `receiveLong` guards this with a comment saying exactly the right
// thing:
//
//	if m.log.Has(keyOf(Message{CID: cid})) {
//		return nil, nil // already delivered this body
//	}
//
// and it never fired, because `Add` indexed the stored record under a DIFFERENT
// key. `keyOf` preferred TxID over CID, so a stored long record was indexed
// under its pointer's txid while the guard asked for the body's CID. The guard
// was right about WHICH fact identifies a re-posted body and wrong about WHERE
// that fact was recorded, so the check could not match a record the same code
// path had just written.
//
// MEASURED 2026-12-22 at f746703c, driving the real Mailbox over one body and
// one in-memory transport:
//
//	deliver(pointer, "tx-first")   -> 1 message stored, count 1
//	deliver(pointer, "tx-second")  -> 1 message stored, count 2
//	List()                            two "long" records, SAME cid, SAME text,
//	                                  txid tx-first and tx-second
//
// The cost is not only a duplicated row. `Deliver` RETURNS the message, and
// `RunScanner` feeds every returned message to the notify callback, so the
// recipient's notification fired a second time for mail they had already been
// told about -- on the one path (an always-on scanner over a public chain) the
// product exists to run.
//
// WHY CID LEADS AND NOT TXID
// --------------------------
// The CID is a function of the body BYTES, so two pointers to one body cannot
// disagree about it. Two posts of one body routinely disagree about their txid.
// Where the two disagree about identity, the one derived from the ciphertext is
// the stronger fact; the txid is a fact about the ENVELOPE. A short text
// whisper carries no body and no CID, so the txid remains the only identity it
// has and the fallback keeps working unchanged.
//
// This does not weaken the hosted noSenderLog promise, which is about what the
// record RETAINS rather than which field keys the index: sanitize() still
// replaces a retained chain txid with an opaque surrogate, because a txid
// resolves to a sender on a public explorer. A CID never named a sender, so
// keying on it exposes nothing the surrogate was protecting.
//
// NEGATIVE CONTROL
// ----------------
// The pin is a git blob sha (f746703c), never `git show HEAD:` -- HEAD becomes
// the fix the moment this is committed. The control re-runs THIS FILE under
// `go test -overlay` with mailbox.go replaced by the pinned pre-fix bytes and
// requires that run to FAIL BY VALUE on the duplicate-count assertion.
//
// Every assertion here touches only API present on BOTH trees (Mailbox.Deliver,
// Mailbox.Count, Mailbox.List, Mailbox.PublicKey, Message.CID, Message.TxID),
// and the fix adds no symbol at all -- `keyOf` kept its name and signature -- so
// the pre-fix package still COMPILES and the control measures behaviour rather
// than dying at build time. A control that dies of a build error proves
// nothing.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/whisper"
)

// repostPrefixBlob is internal/mailbox/mailbox.go as it stood before this fix.
// A literal, NOT `HEAD:` and not `HEAD~1:`: the commit landing this fix must not
// move the control's subject.
const repostPrefixBlob = "f746703cb5cc6f10aa7bcba0fb2f8ff3f842f86f"

const (
	// repostFixedKeyArm is present only AFTER the fix: keyOf must reach the CID
	// arm before the TxID fallback.
	repostFixedKeyArm = `if m.CID != "" {`
	// repostGuardName is the arm the overlay control re-runs by name.
	repostGuardName = "TestARepostedBodyIsOneMessage"
	// repostGuardMessage is the text the guard subprocess must fail on, so the
	// failure names itself rather than being inferred from an exit code.
	repostGuardMessage = "was stored again"
)

// deliverAt posts one pointer under one txid, as a chain scanner would.
func deliverAt(t *testing.T, m *Mailbox, inc chain.Incoming, fetch FetchFunc) []Message {
	t.Helper()
	msgs, err := m.Deliver(context.Background(), inc, whisper.CanonicalCodec{}, fetch)
	if err != nil {
		t.Fatalf("deliver tx %s: %v", inc.TxID, err)
	}
	return msgs
}

// TestARepostedBodyIsOneMessage is THE GUARD. It fails at f746703c: the second
// delivery of one body under a new txid is stored and returned as a second
// message.
func TestARepostedBodyIsOneMessage(t *testing.T) {
	m := openMailbox(t)
	ptr, transport := senderToMailbox(t, m, "one body, two pointers")

	first := deliverAt(t, m, pointerIncoming(t, ptr, "tx-first"), transport.Fetch)
	if len(first) != 1 {
		t.Fatalf("the first delivery stored %d messages, want 1", len(first))
	}
	// The SAME body, announced again under a different chain txid.
	second := deliverAt(t, m, pointerIncoming(t, ptr, "tx-second"), transport.Fetch)

	all, err := m.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("one body posted under 2 txids was stored again: %d records, "+
			"want 1 (%s)", len(all), describeRecords(all))
	}
	// The scanner hands every returned message to the notify callback, so a
	// re-served body notifies the recipient a second time about mail they had
	// already been told about. An empty return is the honest answer.
	if len(second) != 0 {
		t.Fatalf("a re-posted body was stored again and re-announced: Deliver "+
			"returned %d message(s) for a body already held (%s)",
			len(second), describeRecords(second))
	}
	if n, _ := m.Count(); n != 1 {
		t.Fatalf("count = %d after one body and two pointers, want 1", n)
	}
}

// TestAControlTwoDifferentBodiesAreBothStored is the CONTROL, and it runs on
// BOTH trees. "Store nothing twice" would satisfy the guard above while
// destroying delivery; two genuinely different bodies must both land.
func TestAControlTwoDifferentBodiesAreBothStored(t *testing.T) {
	m := openMailbox(t)
	ptrA, trA := senderToMailbox(t, m, "the first body")
	ptrB, trB := senderToMailbox(t, m, "the second body")

	if got := deliverAt(t, m, pointerIncoming(t, ptrA, "tx-a"), trA.Fetch); len(got) != 1 {
		t.Fatalf("first body stored %d messages, want 1", len(got))
	}
	if got := deliverAt(t, m, pointerIncoming(t, ptrB, "tx-b"), trB.Fetch); len(got) != 1 {
		t.Fatalf("a DIFFERENT body was refused: %d messages, want 1", len(got))
	}
	all, _ := m.List()
	if len(all) != 2 {
		t.Fatalf("two different bodies stored as %d records, want 2 (%s)",
			len(all), describeRecords(all))
	}
}

// TestAControlAShortTextWhisperStillDedupesOnItsTxID runs on BOTH trees. A text
// whisper has no body and no CID, so the txid is the only identity it has; the
// fix must not remove it. This is the arm that would catch "prefer the CID"
// written as "ignore the txid".
func TestAControlAShortTextWhisperStillDedupesOnItsTxID(t *testing.T) {
	m := openMailbox(t)
	inc := chain.Incoming{
		TxID:    "tx-text-1",
		Sender:  "alice",
		Payload: whisper.EncodeTextCanonical("a short whisper"),
	}
	if got := deliverAt(t, m, inc, nil); len(got) != 1 {
		t.Fatalf("text whisper stored %d messages, want 1", len(got))
	}
	// The same on-chain payload re-scanned (restart) must not duplicate. The
	// TEETH of this control are the ROW COUNT below: "prefer the CID" written
	// as "ignore the txid" would store the whisper twice, and only List() can
	// see that. What the re-scan RETURNS is a different fact, and asserting it
	// here conflated the two: it required the re-scan to hand back the record,
	// which is the re-announcement `a21c127` removed from the long path and
	// which the text path kept until this change. A held whisper is returned
	// empty now, exactly like a held body, and the store is unchanged.
	if got := deliverAt(t, m, inc, nil); len(got) != 0 {
		t.Fatalf("re-scanned text whisper re-announced %d message(s), want 0; "+
			"a restart must not notify the recipient about mail they already have",
			len(got))
	}
	all, _ := m.List()
	if len(all) != 1 {
		t.Fatalf("a re-scanned text whisper was stored %d times, want 1 (%s)",
			len(all), describeRecords(all))
	}
	if all[0].TxID != "tx-text-1" {
		t.Fatalf("the text record lost its txid: %q", all[0].TxID)
	}
}

// describeRecords renders what is actually on disk, so a failure names the rows
// instead of only counting them.
func describeRecords(msgs []Message) string {
	var b strings.Builder
	for i, msg := range msgs {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString("kind=" + msg.Kind)
		b.WriteString(" cid=" + shortToken(msg.CID))
		b.WriteString(" txid=" + shortToken(msg.TxID))
		b.WriteString(" text=" + msg.Text)
	}
	return b.String()
}

func shortToken(s string) string {
	if s == "" {
		return "<none>"
	}
	if len(s) > 12 {
		return s[:12] + "..."
	}
	return s
}

// TestThePreFixTreeStoresTheRepostedBodyTwice re-runs the guard with mailbox.go
// replaced by the pinned pre-fix bytes and requires it to FAIL on the guard's own
// assertion.
func TestThePreFixTreeStoresTheRepostedBodyTwice(t *testing.T) {
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "-p", repostPrefixBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", repostPrefixBlob, err)
	}
	source := string(out)
	if !strings.Contains(source, "func keyOf(m Message) string {") {
		t.Fatalf("the pinned blob does not carry keyOf; the pin is aimed at the "+
			"wrong artifact. blob=%s", repostPrefixBlob)
	}
	if strings.Contains(source, repostFixedKeyArm) {
		t.Fatalf("the pinned blob already contains the fixed keyOf arm (%q), so "+
			"it cannot be a negative control. blob=%s", repostFixedKeyArm, repostPrefixBlob)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "mailbox.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix mailbox.go: %v", err)
	}
	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "mailbox.go"): replacement,
		},
	}
	payload, err := json.Marshal(overlay)
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, payload, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/mailbox/",
		"-run", "^"+repostGuardName+"$", "-overlay", overlayPath, "-count=1")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	got, runErr := cmd.CombinedOutput()
	text := string(got)

	if runErr == nil {
		t.Fatalf("the pinned pre-fix tree PASSED the guard, so the guard measures "+
			"nothing. blob=%s output=%s", repostPrefixBlob, text)
	}
	// Fail BY VALUE: the guard's own assertion must be the thing that fired. A
	// build error is a failure by ABSENCE and proves nothing about behaviour.
	if !strings.Contains(text, repostGuardMessage) {
		t.Fatalf("the pre-fix tree failed, but not on the guard's assertion -- "+
			"this control measured a build or setup failure instead of the "+
			"defect. want %q in output=%s", repostGuardMessage, text)
	}
	if strings.Contains(text, "build failed") || strings.Contains(text, "cannot find") {
		t.Fatalf("the pre-fix tree did not compile, so nothing was measured. "+
			"output=%s", text)
	}
}
