package whisper

// THE VERIFIED SIGNER WAS COMPUTED AND THEN THROWN AWAY.
//
// THE MEASUREMENT, BEFORE ANY CODE CHANGED
// ---------------------------------------
// internal/secure.Codec.unwrapSender verifies the sender's Ed25519 signature over
// a transcript binding OUR OWN key, refuses unpinned senders once any key is
// pinned, and returns the signing key. mailbox already asked for it, through an
// optional SenderSignedCodec interface.
//
// The whisper receive loop did not. It called only
//
//     codec.DecodeText(inc.Payload)
//     codec.DecodePointer(inc.Payload)
//
// and the variants that return a signer had ZERO call sites in this package
// (`grep -c DecodeTextSender internal/whisper/whisper.go` = 0). Message.Sender was
// therefore inc.Sender: a string the chain backend supplied, which no signature
// vouches for. The CLI printed
//
//     msg <txid>: <text>
//
// with no attribution at all, so a recipient could not tell an authenticated
// message from a claimed one -- the authentication existed and was unobservable
// exactly where a user would look for it. ROADMAP-PRODUCTION bar 2 says sender
// authentication is false; this is one of the reasons.
//
// WHAT IS AND IS NOT CLAIMED
// --------------------------
// Carrying the verified key does NOT make receive an allowlist. An unpinned
// sender's message still arrives -- it now arrives labelled, with SenderSigPub
// set, so a policy layer above (or the reader's own eyes) can decide. Turning
// pinning on by default is a separate change with its own failure mode, and this
// file does not make it.
//
// WHY A FAKE CODEC AND NOT internal/secure
// ----------------------------------------
// internal/secure imports internal/whisper, so a test in this package cannot
// import it back. The seam under test is the interface, not the crypto: what is
// pinned here is that the receive loop PREFERS the sender-aware decode and
// carries its answer, and that a codec which cannot attribute leaves the field
// EMPTY rather than inventing a signer.
//
// WHY THE CONTROL RUNS ON THE SOURCE AND NOT UNDER -overlay
// ---------------------------------------------------------
// A guard naming Msg.SenderSigPub cannot COMPILE against the pre-fix source, and
// a control that fails to build has failed by ABSENCE -- which is no measurement,
// and is the exact trap this repository has already recorded twice. So the
// control runs the SAME predicate the guard runs, against the pinned pre-fix
// blob text, and requires it to answer false by value. Guard and control share
// one instrument, so they cannot disagree about what "carries the signer" means.
//
// The pin is a git blob sha, never `git show HEAD:` -- HEAD becomes the fix the
// moment this is committed.

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
)

// preChangeWhisperBlob is internal/whisper/whisper.go at 5f9497a, before the
// receive loop carried the verified signer. A literal blob id: `HEAD:` would
// become the fixed file the moment this lands and the control would then be
// inspecting its own repair.
const preChangeWhisperBlob = "1b6cfbceb0920389878c846c9ca41e5d57ecf98f"

// signedCodec implements Codec AND SenderSignedCodec, standing in for
// internal/secure.Codec (which cannot be imported here without a cycle).
type signedCodec struct{ sig []byte }

func (s signedCodec) EncodeText(string) (chain.Payload, error) { return nil, nil }
func (s signedCodec) EncodePointer([32]byte, [32]byte) (chain.Payload, error) {
	return nil, nil
}
func (s signedCodec) DecodeText(chain.Payload) (string, bool) { return "plain-decode", true }
func (s signedCodec) DecodePointer(chain.Payload) ([32]byte, [32]byte, bool) {
	return [32]byte{}, [32]byte{}, false
}
func (s signedCodec) DecodeTextSender(chain.Payload) (string, []byte, bool) {
	return "signed-decode", s.sig, true
}
func (s signedCodec) DecodePointerSender(chain.Payload) ([32]byte, [32]byte, []byte, bool) {
	return [32]byte{}, [32]byte{}, s.sig, false
}

// plainCodec implements ONLY Codec -- the pre-existing shape, kept as the
// counter-arm so "not attributable" is distinguishable from "not delivered".
type plainCodec struct{}

func (plainCodec) EncodeText(string) (chain.Payload, error)                { return nil, nil }
func (plainCodec) EncodePointer([32]byte, [32]byte) (chain.Payload, error) { return nil, nil }
func (plainCodec) DecodeText(chain.Payload) (string, bool)                 { return "plain-decode", true }
func (plainCodec) DecodePointer(chain.Payload) ([32]byte, [32]byte, bool) {
	return [32]byte{}, [32]byte{}, false
}

// deliverOne runs RecvChain over the in-memory mock chain and returns the first
// delivered Msg, or fails.
func deliverOne(t *testing.T, codec Codec) Msg {
	t.Helper()
	mc := &mockChain{addr: "mockaddr"}
	mc.items = []chain.Incoming{{
		TxID: "tx-signer", TopoHeight: 1, Sender: "chain-claimed-sender",
		Payload: chain.Payload{0x01},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ch, _ := RecvChain(ctx, mc, codec, chain.WatchOpts{
		MinHeight: 0, Interval: 10 * time.Millisecond,
	})
	for m := range ch {
		return m
	}
	t.Fatal("nothing delivered; the signer question was never asked")
	return Msg{}
}

// TestReceiveCarriesTheVerifiedSigner is the pin.
func TestReceiveCarriesTheVerifiedSigner(t *testing.T) {
	alice := []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
	}
	m := deliverOne(t, signedCodec{sig: alice})

	if m.Text != "signed-decode" {
		t.Fatalf("the loop used the plain decode (%q), so the signer it "+
			"verifies was never offered", m.Text)
	}
	if len(m.SenderSigPub) != 32 {
		t.Fatalf("SenderSigPub has %d bytes, want the 32-byte verified key",
			len(m.SenderSigPub))
	}
	for i := range alice {
		if m.SenderSigPub[i] != alice[i] {
			t.Fatalf("SenderSigPub is not the key the codec returned")
		}
	}
	// The chain's claim must remain visibly DIFFERENT from the verified key: the
	// two facts are distinct and the record must not conflate them.
	if m.Sender == "" || m.Sender == string(alice) {
		t.Fatalf("Sender=%q must remain the chain's own label, not the signer",
			m.Sender)
	}
}

// TestUnattributableCodecLeavesTheFieldEmpty is the counter-arm.
//
// A codec that cannot attribute must leave SenderSigPub NIL. An attributed
// message and an unattributed one have to be distinguishable; inventing a key,
// or stamping the chain label into the field, would be worse than silence.
func TestUnattributableCodecLeavesTheFieldEmpty(t *testing.T) {
	m := deliverOne(t, plainCodec{})
	if m.Text != "plain-decode" {
		t.Fatalf("got %q from a Codec-only codec", m.Text)
	}
	if len(m.SenderSigPub) != 0 {
		t.Fatalf("a codec with no attribution produced a %d-byte signer; it "+
			"must leave the field empty rather than invent one", len(m.SenderSigPub))
	}
}

// receiveLoopCarriesTheSigner is THE INSTRUMENT. The guard and the control both
// call it, so they cannot disagree about what the property means.
func receiveLoopCarriesTheSigner(src string) bool {
	return strings.Contains(src, "SenderSigPub []byte") &&
		strings.Contains(src, "decodeTextSigned(codec, inc.Payload)") &&
		strings.Contains(src, "decodePointerSigned(codec, inc.Payload)") &&
		!strings.Contains(src, "if text, isText := codec.DecodeText(inc.Payload); isText {") &&
		!strings.Contains(src, "if eph, cid, isPtr := codec.DecodePointer(inc.Payload); isPtr {")
}

// TestTheReceiveLoopPrefersTheSenderAwareDecode reads the shipping source.
//
// The behavioural arms above pass with a fake codec; this one asserts the
// shipping loop is the thing that asks, so a future refactor cannot restore the
// plain decode while the fakes still satisfy the behaviour.
func TestTheReceiveLoopPrefersTheSenderAwareDecode(t *testing.T) {
	src := readFile(t, "whisper.go")
	if !receiveLoopCarriesTheSigner(src) {
		t.Fatal("internal/whisper/whisper.go no longer resolves the decode " +
			"through decodeTextSigned/decodePointerSigned, so the verified " +
			"sender is discarded again")
	}
}

// TestControlThePreChangeSourceFailsThisPredicateByValue is the control.
func TestControlThePreChangeSourceFailsThisPredicateByValue(t *testing.T) {
	src := preChangeSource(t)
	// The instrument must be pointed at a real file before its answer counts.
	//
	// MEASURED: the pinned blob is 17,331 bytes and the shipping file is 19,632.
	// My first draft asserted a 20,000-byte floor -- a GUESS -- so the control
	// failed on its own guard rather than on the property, which is exactly the
	// instrument-artifact class this repository keeps recording. The floor now
	// sits below the measured size and the structural checks below it carry the
	// real weight; a size guess is a weak proxy and is labelled as one.
	if len(src) < 15000 {
		t.Fatalf("the pinned blob is %d bytes, far below the measured 17,331 -- "+
			"this control would pass by reading nothing", len(src))
	}
	if !strings.Contains(src, "func RecvChain(") {
		t.Fatal("the pinned blob is not whisper.go: no RecvChain")
	}
	if !strings.Contains(src, "Sender     string") {
		t.Fatal("the pinned blob is not the pre-change Msg struct")
	}

	if receiveLoopCarriesTheSigner(src) {
		t.Fatal("the pre-change source already carried the signer, so this " +
			"guard pins nothing and the fix is a no-op")
	}
	// And specifically: it used the plain decode, which is the defect.
	if !strings.Contains(src, "if text, isText := codec.DecodeText(inc.Payload); isText {") {
		t.Fatal("the pre-change blob does not contain the plain-decode call " +
			"this defect is about, so the predicate is not measuring it")
	}
}

// readFile returns the named source file in this package. The test's working
// directory IS the package directory, so no module lookup is needed; an earlier
// draft shelled out to `go env GOMOD` only to prove the directory was right, and
// a helper that can skip is worse than one that reads and fails.
func readFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	return string(b)
}

// preChangeSource materialises the pinned blob from git, read-only.
func preChangeSource(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "cat-file", "blob", preChangeWhisperBlob).Output()
	if err != nil {
		t.Skipf("the pinned blob is not available in this clone: %v", err)
	}
	return string(out)
}
