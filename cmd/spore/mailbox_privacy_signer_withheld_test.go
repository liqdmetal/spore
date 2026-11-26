package main

// PRIVACY MODE ERASES A VERIFIED SIGNER AND THE RENDERER CALLS THE MAIL UNSIGNED.
//
// `mailbox run -privacy` sets noSenderLog, whose promise is that the HOSTED
// OPERATOR cannot tell WHO sent each message. sanitize() keeps that promise by
// blanking Message.Sender AND Message.SenderSigPub before the record is stored
// (pinned by internal/mailbox/nosender_sigpub_test.go, and correct).
//
// The renderer then reads the blanked field and states the OPPOSITE fact:
//
//	printMessage: signer := "unsigned: no signature vouches for the claimed sender"
//	              if validSenderSigPub(msg.SenderSigPub) { signer = "signed by " + ... }
//
// An empty SenderSigPub has TWO causes and this code can express only one:
//   - no signature was present at all (an injected plaintext payload), and
//   - a signature WAS verified at delivery and then deliberately withheld.
//
// MEASURED at HEAD 36feecf, one real signed delivery through mailbox.Deliver
// with a real secure.Codec pair, then the shipped printMessage:
//
//	privacy=false  signed by f932b32a69f77836...        <- true
//	privacy=true   unsigned: no signature vouches for the claimed sender
//	                                                     <- FALSE: it was signed
//
// WHY THIS IS THE ABSENT-IS-NOT-ZERO FAMILY, NOT A WORDING NIT. printMessage's
// own comment says it exists so that "a genuinely signed message and an
// injected one [are not] rendered IDENTICALLY, so the recipient could not tell
// them apart". The privacy path reintroduced exactly that identical rendering
// on every hosted mailbox, and it did it in the direction that ACCUSES: the
// recipient is told their correspondent sent unattributable mail when the
// signature was in fact verified at delivery.
//
// It is also self-defeating on the operator side. The promise is that the
// operator cannot tell WHO. "This message was signed" is not WHO, so withholding
// it costs the operator nothing while costing the recipient the one fact this
// renderer exists to show.
//
// THE FIX: sanitize() records THAT it withheld a signer (a bool, never the key),
// and printMessage says so in its own words instead of calling the mail
// unsigned. The key is still never retained, so the privacy promise is intact.
//
// STRUCTURE. Every arm below drives the REAL delivery path and reads only the
// RENDERED OUTPUT, so nothing here names a symbol the fix adds and the whole
// file compiles on the pre-fix tree. The guards fail there by BEHAVIOUR (mail
// that was signed, called unsigned), not by a missing field.

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/mailbox"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// prefixSHA is the tree that PREDATES this fix, pinned by sha and never by HEAD
// or a ref: a control read through `HEAD:` stops being a control the moment the
// fix is committed, because HEAD then names the fixed tree.
const prefixSHA = "36feecf879a96e0d01852c29cb78215f6337f34b"

// unsignedClaim is the exact sentence the renderer prints for a message it
// believes carried no signature. Guards turn on this literal so a fix that
// reworded the false claim without removing it cannot pass.
const unsignedClaim = "no signature vouches for the claimed sender"

// delivery is one real signed text-whisper pushed through mailbox.Deliver --
// the shipped path, not a hand-built Message -- plus the signer's raw key, so
// no arm can pass by both sides being empty.
type delivery struct {
	msg mailbox.Message
	sig []byte
	dir string
}

func signedDelivery(t *testing.T, hosted bool) delivery {
	t.Helper()
	dir := t.TempDir()
	m, err := mailbox.Open(dir, nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	m.SetNoSenderLog(hosted)

	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate sender key: %v", err)
	}
	send, err := secure.NewSendCodec(whisper.CanonicalCodec{}, alice.Priv, m.PublicKey())
	if err != nil {
		t.Fatalf("send codec: %v", err)
	}
	recv, err := secure.NewRecvCodec(whisper.CanonicalCodec{}, m.Key())
	if err != nil {
		t.Fatalf("recv codec: %v", err)
	}
	payload, err := send.EncodeText("genuinely signed hello")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	sig, err := secure.SigPubOf(alice.Priv)
	if err != nil {
		t.Fatalf("sigpub: %v", err)
	}
	inc := chain.Incoming{TxID: "tx-privacy-1", Sender: "chain-says-alice",
		TopoHeight: 7, Payload: payload}
	msgs, err := m.Deliver(context.Background(), inc, recv,
		func(context.Context, [32]byte) ([]byte, error) {
			t.Fatal("a text whisper must not trigger a body fetch")
			return nil, nil
		})
	if err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d messages, want 1", len(msgs))
	}
	if len(sig) != 32 {
		t.Fatalf("harness produced a %d-byte signer; every arm would be vacuous", len(sig))
	}
	return delivery{msg: msgs[0], sig: sig, dir: dir}
}

// signerLine is the attribution sentence printMessage emitted for msg.
func attributionLine(t *testing.T, msg mailbox.Message) string {
	t.Helper()
	out := capturePrinted(t, func() { printMessage("", msg) })
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "[") {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "sign") || strings.Contains(lower, "unsigned") ||
			strings.Contains(lower, "withheld") || strings.Contains(lower, "attribut") {
			return trimmed
		}
	}
	t.Fatalf("no attribution line in the rendered output:\n%s", out)
	return ""
}

// ------------------------------------------------------------------- guards

func TestAHostedMailboxDoesNotCallVerifiableMailUnsigned(t *testing.T) {
	d := signedDelivery(t, true)

	line := attributionLine(t, d.msg)
	if strings.Contains(line, unsignedClaim) {
		t.Fatalf("a message whose signature WAS verified at delivery renders as %q.\n"+
			"The privacy policy withheld the signer on purpose; it did not establish "+
			"that no signature exists.\nRendered: %q", unsignedClaim, line)
	}
}

func TestAHostedMailboxSaysTheSignerWasWithheld(t *testing.T) {
	d := signedDelivery(t, true)
	line := attributionLine(t, d.msg)
	lower := strings.ToLower(line)
	if !strings.Contains(lower, "withh") {
		t.Fatalf("the renderer does not say the signer was withheld, so the "+
			"recipient cannot tell a verified-but-erased signature from mail that "+
			"never carried one.\nRendered: %q", line)
	}
	if strings.Contains(line, unsignedClaim) {
		t.Fatalf("the attribution contradicts itself: %q", line)
	}
}

func TestTheWithheldFactSurvivesTheEncryptedLog(t *testing.T) {
	// `mailbox get -dir` renders from the LOG, not from the in-memory delivery,
	// so a fix that only set the fact on the returned value would leave the
	// shipped read path lying.
	d := signedDelivery(t, true)

	reopened, err := mailbox.Open(d.dir, nil)
	if err != nil {
		t.Fatalf("reopen mailbox: %v", err)
	}
	got, err := reopened.Get("tx-privacy-1")
	if err != nil {
		t.Fatalf("get from log: %v", err)
	}
	line := attributionLine(t, *got)
	if strings.Contains(line, unsignedClaim) {
		t.Fatalf("the shipped read path renders stored signed mail as unsigned: %q", line)
	}
	if !strings.Contains(strings.ToLower(line), "withh") {
		t.Fatalf("the withheld fact did not survive the encrypted log: %q", line)
	}
}

func TestTheHostedRecordStillRetainsNeitherSignerNorChainSender(t *testing.T) {
	// The guard above must not be satisfiable by simply keeping the key.
	d := signedDelivery(t, true)
	if d.msg.SenderSigPub != "" {
		t.Fatalf("the hosted record retained the signer key: %q -- the promise is "+
			"that the operator cannot tell WHO", d.msg.SenderSigPub)
	}
	if d.msg.Sender != "" {
		t.Fatalf("the hosted record retained the chain sender: %q", d.msg.Sender)
	}
}

// ----------------------------------------------------------------- controls
// These hold on BOTH trees: a control that only passes post-fix is a guard
// wearing a control's name.

func TestControlALocalMailboxStillShowsTheSigner(t *testing.T) {
	d := signedDelivery(t, false)
	line := attributionLine(t, d.msg)
	want := hex.EncodeToString(d.sig)
	if !strings.Contains(line, want) {
		t.Fatalf("a LOCAL mailbox must still show the verified signer %s...\n"+
			"Rendered: %q", want[:16], line)
	}
}

func TestControlMailWithNoSignatureStillRendersUnsigned(t *testing.T) {
	// The other direction: a payload that genuinely carried no signature must
	// keep saying so, or every injection would look attributable.
	m, err := mailbox.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	inner := whisper.CanonicalCodec{}
	payload, err := inner.EncodeText("injected plaintext, no signer")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	msgs, err := m.Deliver(context.Background(),
		chain.Incoming{TxID: "tx-plain", Sender: "0xobserver", TopoHeight: 3,
			Payload: payload}, inner,
		func(context.Context, [32]byte) ([]byte, error) { return nil, nil })
	if err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d, want 1", len(msgs))
	}
	if !strings.Contains(attributionLine(t, msgs[0]), unsignedClaim) {
		t.Fatal("mail that carried no signature must still be called unsigned")
	}
}

func TestControlTheHostedRenderLeaksNeitherKeyNorChainSender(t *testing.T) {
	d := signedDelivery(t, true)
	out := capturePrinted(t, func() { printMessage("", d.msg) })
	if strings.Contains(strings.ToLower(out), hex.EncodeToString(d.sig)) {
		t.Fatalf("the hosted render leaked the withheld signer key:\n%s", out)
	}
	if strings.Contains(out, "chain-says-alice") {
		t.Fatalf("the hosted render leaked the chain sender:\n%s", out)
	}
}

// ------------------------------------- negative control: the pinned pre-fix sha

func prefixSource(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repoRoot(t), "show",
		prefixSHA+":"+path).Output()
	if err != nil {
		t.Fatalf("read %s at the pinned pre-fix sha %s: %v", path, prefixSHA[:12], err)
	}
	return string(out)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Dir(filepath.Dir(dir))
}

func TestControlThePinnedTreeIsTheOneWithThisDefect(t *testing.T) {
	// A control proves the pinned tree is the RIGHT one, and that it cannot
	// already distinguish a withheld signer -- otherwise every guard above is
	// measuring a tree that never had the defect.
	mm := prefixSource(t, "internal/mailbox/mailbox.go")
	if !strings.Contains(mm, `msg.SenderSigPub = ""`) {
		t.Fatalf("the pinned tree does not blank the signer, so it is not the tree " +
			"this defect lives in")
	}
	if strings.Contains(mm, "SignerWithheld") {
		t.Fatalf("the pinned pre-fix sha %s already distinguishes a withheld "+
			"signer, so the guards above prove nothing", prefixSHA[:12])
	}
	mc := prefixSource(t, "cmd/spore/mailboxcmd.go")
	if !strings.Contains(mc, unsignedClaim) {
		t.Fatalf("the pinned tree does not carry the sentence this fix removes")
	}
	if !strings.Contains(mc, "validSenderSigPub(msg.SenderSigPub)") {
		t.Fatalf("the pinned tree's attribution branch is not the one under test")
	}
}
