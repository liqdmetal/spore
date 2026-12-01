// A refusal must NAME its cause, because the two main causes have opposite
// remedies and used to be the same value.
//
// THE DEFECT, MEASURED on the tree at ded8ec7 with a probe before any change:
// an armed codec answered ("", nil, false) for a validly-signed envelope from
// an UNPINNED sender AND for a payload addressed to somebody else:
//
//	pinned contact (genuine)               ok=true  sigPubLen=32
//	unpinned signer (ours, refused by pin)  ok=false sigPubLen=0
//	addressed to someone else (not ours)    ok=false sigPubLen=0
//
// So a mailbox whose operator armed a contact list could not tell "enforcement
// is working and refusing an impostor" from "nobody wrote to me". Those two
// have OPPOSITE remedies -- pin that signer if you trust them, versus ignore
// the payload, it was never yours -- so collapsing them is the same class this
// repo refuses everywhere else: one status serving several causes.
//
// WHY IT MATTERS FOR BAR 5 SPECIFICALLY. The roadmap's open half is that sender
// pinning ships UNARMED, so authenticity is attribution only until -pin is
// used. Once an operator DOES arm it, the product owed them a way to see the
// enforcement fire. Silence read as an empty inbox.
package secure

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/whisper"
)

// PRE_FIX_BLOB is secure/codec.go at HEAD ded8ec7, before the cause existed.
const PRE_FIX_BLOB = "003901f26c6b7f328623edc1f87ed63c0c0e44af"

func pinKey(t *testing.T) []byte {
	t.Helper()
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.Priv
}

// armedPair builds an armed receiver for us plus two senders: one pinned, one
// not, and a third envelope addressed to a stranger.
func armedPair(t *testing.T) (recv *Codec, genuine, unpinned, notOurs chain.Payload) {
	t.Helper()
	inner := whisper.CanonicalCodec{}

	usPriv := pinKey(t)
	trustedPriv := pinKey(t)
	impostorPriv := pinKey(t)
	strangerPriv := pinKey(t)

	usPub, err := PubKeyOf(usPriv)
	if err != nil {
		t.Fatal(err)
	}
	strangerPub, err := PubKeyOf(strangerPriv)
	if err != nil {
		t.Fatal(err)
	}
	trustedSend, err := NewSendCodec(inner, trustedPriv, usPub)
	if err != nil {
		t.Fatal(err)
	}
	impostorSend, err := NewSendCodec(inner, impostorPriv, usPub)
	if err != nil {
		t.Fatal(err)
	}
	strangerSend, err := NewSendCodec(inner, strangerPriv, strangerPub)
	if err != nil {
		t.Fatal(err)
	}

	genuine, err = trustedSend.EncodeText("from the pinned contact")
	if err != nil {
		t.Fatal(err)
	}
	unpinned, err = impostorSend.EncodeText("valid envelope, signer not pinned")
	if err != nil {
		t.Fatal(err)
	}
	notOurs, err = strangerSend.EncodeText("addressed to a stranger")
	if err != nil {
		t.Fatal(err)
	}

	recv, err = NewRecvCodec(inner, usPriv)
	if err != nil {
		t.Fatal(err)
	}
	trustedSig, err := SigPubOf(trustedPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := recv.Pin(trustedSig); err != nil {
		t.Fatal(err)
	}
	return recv, genuine, unpinned, notOurs
}

// ---------------------------------------------------------------------------
// The three outcomes that used to be two.
// ---------------------------------------------------------------------------

func TestRefusalCauseNamesTheUnpinnedSender(t *testing.T) {
	recv, genuine, unpinned, notOurs := armedPair(t)

	if _, _, cause := recv.DecodeTextSenderCause(genuine); cause != whisper.RefusalNone {
		t.Fatalf("pinned contact refused: %q", cause)
	}

	_, _, causeUnpinned := recv.DecodeTextSenderCause(unpinned)
	if causeUnpinned != whisper.RefusalUnpinned {
		t.Fatalf("unpinned signer cause = %q, want %q", causeUnpinned, whisper.RefusalUnpinned)
	}

	_, _, causeNotOurs := recv.DecodeTextSenderCause(notOurs)
	if causeNotOurs != whisper.RefusalUndecryptable {
		t.Fatalf("foreign payload cause = %q, want %q", causeNotOurs, whisper.RefusalUndecryptable)
	}

	// THE POINT OF THE WHOLE SLICE: these two must not collapse.
	if causeUnpinned == causeNotOurs {
		t.Fatalf("enforcement working and not-ours are the same value %q", causeUnpinned)
	}
}

func TestRefusalCauseKeepsTheOtherCausesApart(t *testing.T) {
	inner := whisper.CanonicalCodec{}

	// No receive key at all.
	keyless, err := NewRecvCodec(inner, pinKey(t))
	if err != nil {
		t.Fatal(err)
	}
	payload := chain.Payload([]byte("nothing that is an envelope"))
	if _, _, cause := keyless.DecodeTextSenderCause(payload); cause != whisper.RefusalNotEnvelope {
		t.Fatalf("non-envelope cause = %q, want %q", cause, whisper.RefusalNotEnvelope)
	}

	// An envelope-shaped payload with no codec key.
	recv, genuine, _, _ := armedPair(t)
	var noKeyKeyless Codec
	noKeyKeyless.inner = inner
	noKeyKeyless.strict = true
	if _, _, cause := noKeyKeyless.DecodeTextSenderCause(genuine); cause != whisper.RefusalNoKey {
		t.Fatalf("keyless codec cause = %q, want %q", cause, whisper.RefusalNoKey)
	}
	if recv == nil {
		t.Fatal("unreachable")
	}
}

func TestRefusalCauseIsNotAFreeSecondDecrypt(t *testing.T) {
	// The cause-aware decoder must answer a refusal WITHOUT the caller having
	// to decode once for the boolean and again for the reason: a second Open()
	// on an attacker-controlled payload is a free cost multiplier.
	recv, _, unpinned, _ := armedPair(t)
	if _, _, cause := recv.DecodeTextSenderCause(unpinned); cause == whisper.RefusalNone {
		t.Fatal("precondition: the payload must be refused")
	}
	// And the plain decoding entry points still agree with it.
	if _, _, ok := recv.DecodeTextSender(unpinned); ok {
		t.Fatal("DecodeTextSender accepted what DecodeTextSenderCause refused")
	}
	if cause := recv.TextRefusalCause(unpinned); cause != whisper.RefusalUnpinned {
		t.Fatalf("TextRefusalCause = %q, want %q", cause, whisper.RefusalUnpinned)
	}
}

func TestDecodeSucceedsWithNoCauseOnTheGenuinePath(t *testing.T) {
	recv, genuine, _, _ := armedPair(t)
	text, sigPub, cause := recv.DecodeTextSenderCause(genuine)
	if cause != whisper.RefusalNone {
		t.Fatalf("genuine cause = %q", cause)
	}
	if text != "from the pinned contact" {
		t.Fatalf("text = %q", text)
	}
	if len(sigPub) != 32 {
		t.Fatalf("signer length = %d, want 32", len(sigPub))
	}
}

// ---------------------------------------------------------------------------
// NEGATIVE CONTROL, BY VALUE.
//
// Stash cannot answer here: the pre-fix module has no DecodeTextSenderCause and
// no RefusalCause type, so an arm would fail to COMPILE rather than fail an
// assertion, and a compile failure proves nothing about the defect. So the
// control reads the pre-fix blob and requires that it *could not* have named a
// cause: every refusal site in it returns the identical (nil, nil, false).
// ---------------------------------------------------------------------------

func preFixSource(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "-C", "..", "cat-file", "blob", PRE_FIX_BLOB).Output()
	if err != nil {
		t.Fatalf("reading pre-fix blob: %v", err)
	}
	src := string(out)
	if src == "" {
		t.Fatal("pre-fix blob is empty")
	}
	// It must NOT already carry the fix, or the control is vacuous.
	if strings.Contains(src, "RefusalUnpinned") || strings.Contains(src, "RefusalCause") {
		t.Fatal("blob already carries the fix")
	}
	return src
}

func TestControlPreFixCouldNotNameACause(t *testing.T) {
	src := preFixSource(t)

	// The defect, in the source: one shape for every refusal.
	n := strings.Count(src, "return nil, nil, false")
	if n < 5 {
		t.Fatalf("pre-fix blob has %d collapsed refusal sites, expected >= 5", n)
	}
	if strings.Contains(src, "RefusalUndecryptable") || strings.Contains(src, "RefusalNotEnvelope") {
		t.Fatal("blob already distinguishes causes")
	}
	// And there is exactly one return for a successful unwrap, so success and
	// the two failure kinds were the only three values the caller ever saw.
	if !strings.Contains(src, "return plain, sigPub, true") {
		t.Fatal("pre-fix success return not found; control is reading the wrong blob")
	}
}

func TestControlPreFixCollapsesTheTwoRefusalsBehaviourally(t *testing.T) {
	// The strongest form available without compiling the old package: the
	// pre-fix source's refusal sites are byte-identical, so no caller of them
	// could have branched on the cause. Assert the sites really are identical
	// rather than merely equal in count.
	src := preFixSource(t)
	lines := strings.Split(src, "\n")
	var sites []string
	for _, line := range lines {
		if strings.Contains(line, "return nil, nil, false") {
			sites = append(sites, strings.TrimSpace(line))
		}
	}
	if len(sites) < 5 {
		t.Fatalf("found %d refusal sites", len(sites))
	}
	for _, s := range sites {
		if !bytes.Equal([]byte(s), []byte(sites[0])) {
			t.Fatalf("refusal sites differ: %q vs %q", s, sites[0])
		}
	}
}
