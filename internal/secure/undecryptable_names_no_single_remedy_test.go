// A refusal cause may say what it KNOWS and no more: "undecryptable" is four
// situations the envelope format cannot tell apart, so it must not name one
// remedy.
//
// THE DEFECT, MEASURED 2026-12-03 at 6fea424 by driving the real codec with the
// repo's own fixture idiom (NewSendCodec/NewRecvCodec, EncodeText ->
// DecodeTextSenderCause):
//
//	A good                  cause=""                 text="hello"
//	B forged sig            cause="undecryptable"
//	C other recipient       cause="undecryptable"
//	D bad ciphertext        cause="undecryptable"
//
// and at the raw Open() boundary every one of the four failing inputs returns
// ErrSig -- not ErrDecrypt -- because openSigned verifies the signature BEFORE
// it decrypts and the signed transcript binds the RECIPIENT's public key. An
// envelope built for somebody else fails the same check a forgery fails.
//
// The cause comment claimed a single remedy: "the sender used the wrong
// recipient key". True of C. Wrong about B, where the useful action is to
// distrust the channel, and wrong about D, where the message was corrupted in
// transit and re-asking for a key achieves nothing.
//
// WHY THIS IS NOT A MISSING DISTINCTION TO BE ADDED. There is no field left to
// branch on: one Ed25519 verification covers all three, and the recipient key
// is inside the transcript. Splitting the cause would mean inventing a signal
// the format does not carry, so the honest fix is to stop the CAUSE CLAIMING a
// diagnosis it cannot make.
package secure

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/whisper"
)

// PRE_FIX_REV is the commit before the cause comment was corrected. A LITERAL,
// never HEAD~1: a revision expression re-resolves as commits land, which
// silently made two lanes' negative controls vacuous on 2026-12-03.
const PRE_FIX_REV = "6fea424"

// indistinguishable builds one payload per situation that funnels into the same
// cause, plus a good payload so the arm can prove the codec is working at all.
func indistinguishable(t *testing.T) (recv *Codec, good, forged, other, corrupt chain.Payload) {
	t.Helper()
	inner := whisper.CanonicalCodec{}

	usPriv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	usPub, err := PubKeyOf(usPriv.Priv)
	if err != nil {
		t.Fatal(err)
	}
	senderPriv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	strangerPriv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	strangerPub, err := PubKeyOf(strangerPriv.Priv)
	if err != nil {
		t.Fatal(err)
	}

	send, err := NewSendCodec(inner, senderPriv.Priv, usPub)
	if err != nil {
		t.Fatal(err)
	}
	good, err = send.EncodeText("hello")
	if err != nil {
		t.Fatal(err)
	}

	// B: clobber the first SIGNATURE byte. kind(1)+sigPub(32)+ephPub(32)+nonce(24)
	forged = append(chain.Payload(nil), good...)
	forged[1+32+32+24] ^= 0xff

	// D: clobber CIPHERTEXT. The signature no longer covers it either, because
	// the transcript binds ctHash -- which is exactly why this is not separable.
	corrupt = append(chain.Payload(nil), good...)
	corrupt[len(corrupt)-1] ^= 0xff

	// C: a valid envelope addressed to somebody else.
	strangerSend, err := NewSendCodec(inner, strangerPriv.Priv, strangerPub)
	if err != nil {
		t.Fatal(err)
	}
	other, err = strangerSend.EncodeText("not for you")
	if err != nil {
		t.Fatal(err)
	}

	recv, err = NewRecvCodec(inner, usPriv.Priv)
	if err != nil {
		t.Fatal(err)
	}
	return recv, good, forged, other, corrupt
}

// ------------------------------------------------------------------- the guard

func TestUndecryptableCauseClaimsNoSingleRemedy(t *testing.T) {
	// The behaviour first: three situations, one cause. This is what makes the
	// comment's broadened wording TRUE rather than merely quieter.
	recv, good, forged, other, corrupt := indistinguishable(t)

	if text, _, cause := recv.DecodeTextSenderCause(good); cause != whisper.RefusalNone || text != "hello" {
		t.Fatalf("the good envelope did not decode: %q %q", text, cause)
	}

	for _, row := range []struct {
		name string
		p    chain.Payload
	}{
		{"forged signature", forged},
		{"other recipient", other},
		{"corrupted ciphertext", corrupt},
	} {
		if _, _, cause := recv.DecodeTextSenderCause(row.p); cause != whisper.RefusalUndecryptable {
			t.Fatalf("%s: cause = %q, want %q -- the arm requires these to be "+
				"indistinguishable, and if that changed the wording must be "+
				"re-derived rather than assumed",
				row.name, cause, whisper.RefusalUndecryptable)
		}
	}
}

func TestTheUndecryptableTextDoesNotNameOneCause(t *testing.T) {
	// The text itself. The pre-fix sentence pointed every operator at the
	// sender's recipient key, which is the wrong action for three of the four.
	doc := causeVocabularySource(t)
	block := undecryptableBlock(t, doc)

	for _, forbidden := range []string{
		"the sender used the wrong recipient",
		"Remedy: pass -key for the recipient",
	} {
		if strings.Contains(block, forbidden) {
			t.Fatalf("the undecryptable cause still names a single remedy %q, "+
				"but three of the four situations it covers are not fixed by "+
				"that action:\n%s", forbidden, block)
		}
	}
	if !strings.Contains(block, "cannot tell") && !strings.Contains(block, "inseparable") {
		t.Fatalf("the cause does not state that it cannot separate these:\n%s", block)
	}
}

func TestTheOtherCausesKeepTheirSingleRemedy(t *testing.T) {
	// The counterweight: broaden EVERY cause and refusals stop being actionable.
	// A cause that CAN name its own fix must still do so.
	doc := causeVocabularySource(t)
	for _, tc := range []struct{ cause, want string }{
		{"RefusalNoKey", "pass -key"},
		{"RefusalUnpinned", "must never be silent"},
	} {
		block := blockFor(t, doc, tc.cause)
		if !strings.Contains(block, tc.want) {
			t.Fatalf("%s lost its own remedy (%q); broadening undecryptable "+
				"must not make every cause vague:\n%s", tc.cause, tc.want, block)
		}
	}
}

// ------------------------------------------------------------------- controls

func TestControlThePreFixTextNamedOneRemedy(t *testing.T) {
	// By value: the pinned revision must actually carry the sentence this pin
	// is written against, or the guard bounds nothing.
	proc := exec.Command("git", "-C", repoRoot(t), "show",
		PRE_FIX_REV+":internal/whisper/refusal.go")
	out, err := proc.Output()
	if err != nil {
		t.Fatalf("cannot materialise %s:internal/whisper/refusal.go: %v",
			PRE_FIX_REV, err)
	}
	block := undecryptableBlock(t, string(out))
	if !strings.Contains(block, "the sender used the wrong recipient") {
		t.Fatalf("the pinned revision does not name a single remedy, so this "+
			"control is not reproducing the defect:\n%s", block)
	}
	if strings.Contains(block, "cannot tell") || strings.Contains(block, "inseparable") {
		t.Fatalf("the pinned revision already states the inseparability, so it " +
			"is not the pre-fix text")
	}
}

func TestControlTheGuardBitesOnThePreFixText(t *testing.T) {
	// The guard, applied to the pre-fix source, must FAIL. A guard that passes
	// on both trees measures nothing.
	proc := exec.Command("git", "-C", repoRoot(t), "show",
		PRE_FIX_REV+":internal/whisper/refusal.go")
	out, err := proc.Output()
	if err != nil {
		t.Fatalf("cannot materialise the pre-fix revision: %v", err)
	}
	block := undecryptableBlock(t, string(out))
	namedOneRemedy := strings.Contains(block, "the sender used the wrong recipient")
	statedInseparability := strings.Contains(block, "cannot tell") ||
		strings.Contains(block, "inseparable")
	if !namedOneRemedy {
		t.Fatalf("the pre-fix text does not name a remedy, so the guard would "+
			"pass on both trees:\n%s", block)
	}
	if statedInseparability {
		t.Fatalf("the pre-fix text already states the inseparability")
	}
}

// ---------------------------------------------------------------- the helpers

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(dir + "/go.mod"); err == nil {
			return dir
		}
		dir = dir[:strings.LastIndex(dir, string(os.PathSeparator))]
	}
	t.Fatal("could not find the repo root")
	return ""
}

func causeVocabularySource(t *testing.T) string {
	t.Helper()
	// The vocabulary lives in internal/whisper/refusal.go. This test file is in
	// internal/secure/, so a bare "refusal.go" resolves to nothing -- my first
	// version did exactly that and two arms failed on a missing file, which is
	// an ERROR, not a verdict.
	raw, err := os.ReadFile("../whisper/refusal.go")
	if err != nil {
		t.Fatalf("read ../whisper/refusal.go: %v", err)
	}
	return string(raw)
}

// undecryptableBlock returns the comment + const line for RefusalUndecryptable.
func undecryptableBlock(t *testing.T, src string) string {
	t.Helper()
	return blockFor(t, src, "RefusalUndecryptable")
}

// blockFor returns the comment block immediately preceding a const name.
func blockFor(t *testing.T, src, name string) string {
	t.Helper()
	idx := strings.Index(src, name+" RefusalCause")
	if idx < 0 {
		t.Fatalf("%s is not declared in the vocabulary", name)
	}
	// Walk backwards to the start of the contiguous comment block.
	start := idx
	for {
		lineStart := strings.LastIndex(src[:start], "\n")
		if lineStart < 0 {
			break
		}
		prev := strings.LastIndex(src[:lineStart], "\n")
		if prev < 0 {
			prev = 0
		}
		line := strings.TrimSpace(src[prev:lineStart])
		if !strings.HasPrefix(line, "//") {
			break
		}
		start = prev
	}
	return src[start:idx]
}
