package main

// T1 sender authentication: the mailbox receive path must be able to ARM a pin.
//
// docs/SENDER_AUTH.md:31 tells the user "once the recipient pins their contacts'
// sig keys, unpinned senders' mail never decodes", and secure.Codec.Pin has
// carried that contract since envelope v2. Measured before this change, the
// accept list had ZERO production call sites -- 0 in non-test code, 5 in tests --
// so the only way to arm it was from a test. The doc described the library and
// the product shipped unauthenticated.
//
// STRUCTURE: every assertion drives mailboxCodec() and then measures the
// CONSEQUENCE a user can observe -- does a given sender's mail decode. Nothing
// here names pinsFromFlags, repeatedPins or any other symbol this change adds,
// because a test that called them would fail on the pre-fix tree by a COMPILE
// ERROR, which bounds no behaviour. The flags are registered here with the plain
// standard-library API, exactly as the pre-fix tree would accept them.
//
// A plain fs.String("pin", ...) is enough on the fixed tree as well, because the
// reader takes the value out of Lookup("pin").Value.String() rather than
// requiring a particular flag type.

import (
	"bytes"
	"flag"
	"log"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/mailbox"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// pinRig is one signed message from alice to a real mailbox, plus the hex keys
// the operator would pin.
type pinRig struct {
	mailbox  *mailbox.Mailbox
	payload  []byte
	hexAlice string
	hexOther string
}

func newPinRig(t *testing.T) pinRig {
	t.Helper()
	dir := t.TempDir()
	m, err := mailbox.Open(dir, nil)
	if err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}
	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	send, err := secure.NewSendCodec(whisper.CanonicalCodec{}, alice.Priv, m.PublicKey())
	if err != nil {
		t.Fatalf("NewSendCodec: %v", err)
	}
	payload, err := send.EncodeText("from alice")
	if err != nil {
		t.Fatalf("EncodeText: %v", err)
	}
	aliceSig, err := secure.SigPubOf(alice.Priv)
	if err != nil {
		t.Fatal(err)
	}
	otherSig, err := secure.SigPubOf(other.Priv)
	if err != nil {
		t.Fatal(err)
	}
	return pinRig{
		mailbox:  m,
		payload:  payload,
		hexAlice: hexOf(aliceSig),
		hexOther: hexOf(otherSig),
	}
}

func hexOf(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexdigits[c>>4], hexdigits[c&0x0f])
	}
	return string(out)
}

// decodes builds the receive codec the SHIPPED binary builds, and reports
// whether alice's message survives it.
func (r pinRig) decodes(t *testing.T, register func(*flag.FlagSet)) bool {
	t.Helper()
	fs := flag.NewFlagSet("mailbox run", flag.ContinueOnError)
	fs.String("chain", "evm", "chain backend")
	register(fs)
	codec := mailboxCodec(fs, r.mailbox, "mailbox")
	sc, ok := codec.(*secure.Codec)
	if !ok {
		t.Fatalf("mailboxCodec returned %T, want *secure.Codec on a public chain", codec)
	}
	_, _, ok = sc.DecodeTextSender(r.payload)
	return ok
}

// ------------------------------------------------------------------ guards ---
// Each fails on the pre-fix tree because the pin never reached the codec, so
// alice's mail arrived despite the operator naming a different key.

func TestMailboxPinRefusesAMessageFromAnUnpinnedSender(t *testing.T) {
	r := newPinRig(t)
	pinnedOther := func(fs *flag.FlagSet) { fs.String("pin", "", "x") }
	if r.decodes(t, func(fs *flag.FlagSet) {
		pinnedOther(fs)
		fs.Set("pin", r.hexOther)
	}) {
		t.Fatal("pinning a DIFFERENT sender's key still let this sender's mail decode: " +
			"the -pin flag does not reach the receive codec, so pinning is attribution " +
			"only and " + "no shipped binary can enforce sender authentication")
	}
}

func TestMailboxPinArmsOnceForEachOfSeveralContacts(t *testing.T) {
	r := newPinRig(t)
	// Two pins, comma-separated in ONE flag value, neither of them alice's.
	if r.decodes(t, func(fs *flag.FlagSet) {
		fs.String("pin", "", "x")
		fs.Set("pin", r.hexOther+","+strings.Repeat("ab", 32))
	}) {
		t.Fatal("a multi-key pin list let an unlisted sender's mail decode")
	}
}

func TestMailboxWarnsThatAPinCannotBeEnforcedOnDero(t *testing.T) {
	// A DERO NATIVE whisper payload carries no envelope signer, so no pinned key
	// can be checked against it. Accepting -pin silently there reproduces the
	// exact defect: an operator who believes a trust anchor covers everything
	// when one shape of mail is outside it.
	//
	// THIS TEST USED TO REQUIRE THE WORD "IGNORED", AND THAT SENTENCE WAS FALSE.
	// Measured 2026-12-10 through mailboxCodec: the old dero branch returned the
	// bare whisper.DeroCodec{}, which cannot open an envelope at all, so a DERO
	// mailbox with a pin for alice refused alice's OWN signed envelope and
	// recorded it as cause_unreported. The pin was not merely unenforceable — the
	// lane armed nothing AND threw away mail minted by the documented send path
	// (secureSendCodec builds a signed envelope whenever -key and -peer-pub are
	// given). "IGNORED on chain dero" understated coverage as badly as an
	// overclaim would, and hid the discard. The arm now pins the usable claim: the
	// residual is named as a SHAPE of mail, not as the whole chain.
	r := newPinRig(t)
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	fs := flag.NewFlagSet("mailbox run", flag.ContinueOnError)
	fs.String("chain", "dero", "chain backend")
	fs.String("pin", "", "x")
	if err := fs.Set("pin", r.hexOther); err != nil {
		t.Fatal(err)
	}
	_ = mailboxCodec(fs, r.mailbox, "mailbox")

	out := buf.String()
	if strings.Contains(out, "IGNORED") {
		t.Fatalf("a -pin value on chain dero is still reported as IGNORED, which was "+
			"the discarded-pin defect rather than a caveat; log said: %q", out)
	}
	// The limitation must still be stated, or the fix trades an underclaim for
	// an overclaim.
	if !strings.Contains(out, "native") || !strings.Contains(out, "envelope") {
		t.Fatalf("a -pin value on chain dero was accepted without telling the "+
			"operator what it does not cover: a DERO native whisper carries no "+
			"envelope signer, so it decodes with or without a pin. log said: %q", out)
	}
}

// ---------------------------------------------------------------- controls ---
// These pass on BOTH trees: they hold the un-pinned default and the correct-pin
// case steady, so a guard above cannot be satisfied by refusing everything.

func TestControlPinningTheSendersOwnKeyStillAdmitsTheirMail(t *testing.T) {
	r := newPinRig(t)
	if !r.decodes(t, func(fs *flag.FlagSet) {
		fs.String("pin", "", "x")
		fs.Set("pin", r.hexAlice)
	}) {
		t.Fatal("pinning the CORRECT sender's key refused their mail: a pin that bricks " +
			"the inbox is the failure mode pin canonicalization exists to prevent")
	}
}

func TestControlNoPinFlagKeepsTheDocumentedUnpinnedBehaviour(t *testing.T) {
	r := newPinRig(t)
	if !r.decodes(t, func(fs *flag.FlagSet) {}) {
		t.Fatal("with no -pin at all, a validly signed message was refused: the " +
			"unpinned default must still deliver")
	}
}

func TestControlAnEmptyPinValueIsNotAPin(t *testing.T) {
	r := newPinRig(t)
	if !r.decodes(t, func(fs *flag.FlagSet) {
		fs.String("pin", "", "x") // registered but never set
	}) {
		t.Fatal("a registered-but-unset -pin armed the accept list: -pin && empty " +
			"would then refuse every message for an operator who passed no pin")
	}
}
