package secure

// Contact pinning must canonicalize its argument, because arming the accept
// list with a spelling that can never match silently refuses EVERY message.
//
// MEASURED at e5f1926, on a codec that decrypts a real signed envelope and with
// the CORRECT sender's key as the pin (only the spelling varying):
//
//	pin argument          armed  pinned sender's mail arrives
//	lowercase hex         true   true     <- the one spelling that worked
//	raw 32 bytes          true   true
//	UPPERCASE hex         true   false    <- same key, different case
//	" " + hex + " "       true   false    <- same key, pasted with spaces
//	truncated hex (62)    true   false    <- not a key at all
//	31 raw bytes          true   false
//	prose "alice"         true   false
//
// unwrapSender compares the verified signer against a lowercase hex encoding,
// so any other spelling arms the list and then matches nothing. The operator
// believes they pinned Alice; the inbox quietly rejects all mail, including
// Alice's, and nothing says why. That is a safety control armed into a state
// that refuses everything — the inverse of a halt flag that silently fails to
// halt, and no better.
//
// STRUCTURE: every assertion below measures the CONSEQUENCE a reader can
// observe — does the pinned sender's message decode — and never the error this
// fix adds. A test that captured `err := c.Pin(...)` would fail on the pre-fix
// tree by a COMPILE ERROR, which bounds no behaviour at all. The ErrBadPin
// contract is pinned separately in pin_error_test.go, which by design does not
// compile against the old signature.

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/whisper"
)

type pinFixture struct {
	payload    chain.Payload
	bobPriv    []byte
	aliceSig   []byte
	mallorySig []byte
	hexAlice   string
}

func newPinFixture(t *testing.T) pinFixture {
	t.Helper()
	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	mallory, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	send, err := NewSendCodec(whisper.CanonicalCodec{}, alice.Priv, bob.Pub)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := send.EncodeText("from alice")
	if err != nil {
		t.Fatal(err)
	}
	aliceSig, err := SigPubOf(alice.Priv)
	if err != nil {
		t.Fatal(err)
	}
	mallorySig, err := SigPubOf(mallory.Priv)
	if err != nil {
		t.Fatal(err)
	}
	return pinFixture{
		payload:    payload,
		bobPriv:    bob.Priv,
		aliceSig:   aliceSig,
		mallorySig: mallorySig,
		hexAlice:   hex.EncodeToString(aliceSig),
	}
}

// arrives pins `pin` and reports whether alice's message decodes.
func (f pinFixture) arrives(t *testing.T, pin []byte) bool {
	t.Helper()
	recv, err := NewRecvCodec(whisper.CanonicalCodec{}, f.bobPriv)
	if err != nil {
		t.Fatal(err)
	}
	if pin != nil {
		// Discarded on purpose: this file must compile against the pre-fix
		// signature, where Pin returns nothing.
		recv.Pin(pin) //nolint:errcheck
	}
	_, _, ok := recv.DecodeTextSender(f.payload)
	return ok
}

// ---------------------------------------------------------------- guards ----
// Each fails on the pre-fix tree because the pinned sender's mail is refused.

func TestPinnedUppercaseHexStillAdmitsThePinnedSender(t *testing.T) {
	f := newPinFixture(t)
	upper := strings.ToUpper(f.hexAlice)
	if upper == f.hexAlice {
		t.Fatal("fixture is not lowercase hex; test cannot discriminate case")
	}
	if !f.arrives(t, []byte(upper)) {
		t.Fatal("pinning the CORRECT sender's key in uppercase refused their mail: " +
			"the accept list was armed with a spelling that can never match")
	}
}

func TestPinnedHexWithSurroundingSpaceStillAdmits(t *testing.T) {
	f := newPinFixture(t)
	padded := []byte("  " + f.hexAlice + "\n")
	if !f.arrives(t, padded) {
		t.Fatal("pinning the CORRECT sender's key with a pasted space refused their " +
			"mail: trimming is the difference between a working pin and a bricked inbox")
	}
}

func TestMalformedPinDoesNotSilentlyBrickTheInbox(t *testing.T) {
	// A pin that is not a key at all. On the pre-fix tree this arms the accept
	// list with the literal string and every message is then refused, with
	// nothing reported at pin time.
	f := newPinFixture(t)
	if !f.arrives(t, []byte("alice")) {
		t.Fatal("a nonsense pin armed the accept list and refused all mail")
	}
}

func TestTruncatedPinDoesNotSilentlyBrickTheInbox(t *testing.T) {
	f := newPinFixture(t)
	if !f.arrives(t, []byte(f.hexAlice[:62])) {
		t.Fatal("a truncated pin armed the accept list and refused all mail")
	}
}

func TestUndersizedRawPinDoesNotSilentlyBrickTheInbox(t *testing.T) {
	f := newPinFixture(t)
	if !f.arrives(t, f.aliceSig[:31]) {
		t.Fatal("a 31-byte pin armed the accept list and refused all mail")
	}
}

// -------------------------------------------------------------- controls ----
// These pass on BOTH trees: the spellings that already worked, and the refusal
// that pinning exists for. Without them, "mail arrives" could be satisfied by
// a codec that enforces nothing.

func TestCorrectLowercaseHexPinAdmits(t *testing.T) {
	f := newPinFixture(t)
	if !f.arrives(t, []byte(f.hexAlice)) {
		t.Fatal("lowercase hex pinned the wrong way")
	}
}

func TestRaw32BytePinAdmits(t *testing.T) {
	f := newPinFixture(t)
	if !f.arrives(t, f.aliceSig) {
		t.Fatal("raw 32-byte pin refused the pinned sender")
	}
}

func TestUnpinnedCodecAcceptsAValidSignature(t *testing.T) {
	f := newPinFixture(t)
	if !f.arrives(t, nil) {
		t.Fatal("no pin at all must still accept a valid signature (documented " +
			"un-pinned behaviour)")
	}
}

func TestPinningADifferentSenderStillRefuses(t *testing.T) {
	// THE REFUSAL PINNING EXISTS FOR. Canonicalizing must not weaken it: a
	// correctly-formed pin for someone else still drops alice's mail.
	f := newPinFixture(t)
	if f.arrives(t, f.mallorySig) {
		t.Fatal("pinning mallory admitted alice: canonicalization must not turn " +
			"the allowlist into a no-op")
	}
}

func TestUppercasePinForADifferentSenderStillRefuses(t *testing.T) {
	// The same refusal, spelled in uppercase, so the canonicalization added
	// above cannot be confused with accepting everyone.
	f := newPinFixture(t)
	if f.arrives(t, []byte(strings.ToUpper(hex.EncodeToString(f.mallorySig)))) {
		t.Fatal("an uppercase pin for mallory admitted alice")
	}
}
