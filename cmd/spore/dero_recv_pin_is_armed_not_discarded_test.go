package main

// A PIN ON `msg recv -chain dero` WAS THROWN AWAY, AND THE WARNING SAID THE
// MECHANISM COULD NOT EXIST. The mechanism could, and can, and does.
//
// MEASURED 2026-12-09 through secureRecvCodec -- the function the shipped
// binary calls -- with -key and -pin both set, handing it a SIGNED envelope from
// a sender whose key is NOT the pinned one:
//
//   legacy codec with the pin armed directly ... cause=sender_not_pinned, REFUSED
//   the shipped dero branch (pre-fix)        ... decoded, sigPub non-nil, cause=""
//
// Both halves of the old warning were therefore false:
//
//   "DERO whisper payloads carry no envelope signer" -- only the NATIVE
//   whisper has no signer. `secureSendCodec` builds a signed envelope for
//   `-chain dero` whenever -key and -peer-pub are given, so signed DERO mail is
//   exactly what the documented send path mints.
//
//   "so no pinned key can be enforced on this chain" -- the codec's pin check
//   is chain-agnostic (it runs on the unwrapped envelope, after Open), so a pin
//   enforces on DERO envelopes the moment this branch arms one.
//
// The cost was not cosmetic: an operator who pinned a contact and then received
// an envelope signed by someone else was told no enforcement existed, and the
// pin they had already supplied was discarded by a branch that logged IGNORED.
//
// WHAT IS STILL TRUE, and the fix must keep true: a DERO-native whisper is not
// an envelope at all, so no pin can cover it. That is why this branch is NOT the
// strict codec -- switching to NewRecvCodec would brick the native mail the
// branch exists to read. The residual is one STATE named in a note line, not
// the whole chain, and the control below holds it.
//
// STRUCTURE. Every assertion drives secureRecvCodec and measures the
// user-observable consequence: does a given sender's mail decode. The pin arm
// fails on the pre-fix tree by BEHAVIOUR (mail it should refuse arrives), not by
// a missing symbol, so the file compiles on both trees.

import (
	"bytes"
	"flag"
	"log"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// deroRig is a signed DERO-envelope message from mallory to bob, plus bob's key
// and the hex of alice's signing key (the one the operator pins).
type deroRig struct {
	fromMallory []byte // signed envelope, unpinned signer
	fromAlice   []byte // signed envelope, pinned signer
	native      []byte // DERO-native whisper, no envelope, no signer
	bobHex      string
	aliceHex    string
}

func newDeroRig(t *testing.T) deroRig {
	t.Helper()
	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	mallory, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// Both senders use the DERO INNER codec, which is what the shipped send
	// codec does for -chain dero, so the inner decode succeeds and any refusal
	// is about the PIN rather than an inner-codec mismatch.
	sendM, err := secure.NewSendCodec(whisper.DeroCodec{}, mallory.Priv, bob.Pub)
	if err != nil {
		t.Fatal(err)
	}
	fromMallory, err := sendM.EncodeText("mallory, never pinned")
	if err != nil {
		t.Fatal(err)
	}
	sendA, err := secure.NewSendCodec(whisper.DeroCodec{}, alice.Priv, bob.Pub)
	if err != nil {
		t.Fatal(err)
	}
	fromAlice, err := sendA.EncodeText("alice, pinned")
	if err != nil {
		t.Fatal(err)
	}
	native, err := (whisper.DeroCodec{}).EncodeText("native dero whisper")
	if err != nil {
		t.Fatal(err)
	}
	aliceSig, err := secure.SigPubOf(alice.Priv)
	if err != nil {
		t.Fatal(err)
	}
	return deroRig{
		fromMallory: fromMallory,
		fromAlice:   fromAlice,
		native:      native,
		bobHex:      hexOf(bob.Priv),
		aliceHex:    hexOf(aliceSig),
	}
}

// deroRecv builds the shipped `msg recv -chain dero` codec and reports what it
// logged, so an arm can measure either the decode outcome or the announcement.
func (r deroRig) deroRecv(t *testing.T, pin string, allowNative ...bool) (*secure.Codec, string) {
	t.Helper()
	fs := flag.NewFlagSet("msg recv", flag.ContinueOnError)
	fs.String("chain", "dero", "chain backend")
	fs.String("key", "", "our spore priv key (64 hex)")
	fs.String("pin", "", "pin a sender's Ed25519 signing key")
	fs.Bool("allow-unauthenticated-dero", false, "explicitly accept unsigned DERO whispers")
	if len(allowNative) > 0 && allowNative[0] {
		_ = fs.Set("allow-unauthenticated-dero", "true")
	}
	if err := fs.Set("key", r.bobHex); err != nil {
		t.Fatalf("set key: %v", err)
	}
	if pin != "" {
		if err := fs.Set("pin", pin); err != nil {
			t.Fatalf("set pin: %v", err)
		}
	}
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	codec := secureRecvCodec(fs, "dero")
	logged := buf.String()
	sc, ok := codec.(*secure.Codec)
	if !ok {
		t.Fatalf("secureRecvCodec -chain dero returned %T, want *secure.Codec "+
			"(NewRecvCodecLegacy still wraps the inner codec)", codec)
	}
	return sc, logged
}

// ------------------------------------------------------------------ guard ---

// TestDeroRecvRefusesAnUnpinnedSignerOnASignedEnvelope is the guard. It fails on
// the pre-fix tree because the pin never reached the codec.
func TestDeroRecvRefusesAnUnpinnedSignerOnASignedEnvelope(t *testing.T) {
	r := newDeroRig(t)
	sc, _ := r.deroRecv(t, r.aliceHex)
	if _, _, ok := sc.DecodeTextSender(r.fromMallory); ok {
		t.Fatal("`msg recv -chain dero -pin <alice>` DECODED a signed envelope " +
			"minted by mallory: the pin was accepted, logged as IGNORED, and " +
			"discarded, so an operator who pinned a contact still reads forged " +
			"mail on this chain while the warning claims enforcement is impossible")
	}
}

// TestDeroRecvNamesTheUnpinnedSignerOnRefusal proves the refusal is
// distinguishable from "nobody wrote to me" -- the same requirement
// TextRefusalCause exists for on every other chain.
func TestDeroRecvNamesTheUnpinnedSignerOnRefusal(t *testing.T) {
	r := newDeroRig(t)
	sc, _ := r.deroRecv(t, r.aliceHex)
	cause := sc.TextRefusalCause(r.fromMallory)
	if cause != whisper.RefusalUnpinned {
		t.Fatalf("a signed DERO envelope from an unpinned sender gave cause %q, "+
			"want %q: a pin refusal must be distinguishable from an "+
			"undecryptable or foreign payload", cause, whisper.RefusalUnpinned)
	}
}

// TestDeroRecvNoLongerClaimsAPinIsIgnored asserts the operator is no longer told
// the mechanism cannot exist on this chain.
func TestDeroRecvNoLongerClaimsAPinIsIgnored(t *testing.T) {
	r := newDeroRig(t)
	_, logged := r.deroRecv(t, r.aliceHex)
	lower := strings.ToLower(logged)
	if strings.Contains(lower, "ignored") {
		t.Fatalf("`msg recv -chain dero -pin ...` still reports the pin as "+
			"IGNORED, which is the discarded-pin defect; log=%q", logged)
	}
	if !strings.Contains(lower, "armed") {
		t.Fatalf("an armed dero pin is not announced as ARMED, so the operator "+
			"cannot tell enforcement is on; log=%q", logged)
	}
}

// ---------------------------------------------------------------- controls --
// These must hold on BOTH trees. They bound the guard: a "fix" that refused the
// pinned contact, that bricked native DERO mail, or that invented enforcement
// where none can exist fails here.

func TestControlDeroRecvAdmitsThePinnedSender(t *testing.T) {
	r := newDeroRig(t)
	sc, _ := r.deroRecv(t, r.aliceHex)
	text, sigPub, ok := sc.DecodeTextSender(r.fromAlice)
	if !ok {
		t.Fatal("`msg recv -chain dero -pin <alice>` REFUSED alice's own mail: " +
			"arming a pin must not brick the inbox of the contact it pins")
	}
	if text != "alice, pinned" {
		t.Fatalf("decoded text = %q, want %q", text, "alice, pinned")
	}
	if sigPub == nil {
		t.Fatal("the decoded message carries no signing key, so attribution " +
			"was lost on the pinned path")
	}
}

func TestDeroRecvNativeRequiresExplicitOptIn(t *testing.T) {
	// THE LOAD-BEARING CONTROL ON THE RESIDUAL. A DERO-native whisper is not an
	// envelope and has no signer, so no pin can cover it. Switching this branch
	// to NewRecvCodec would refuse it and lock the user out of exactly the mail
	// the legacy codec exists to keep readable.
	r := newDeroRig(t)
	sc, _ := r.deroRecv(t, r.aliceHex)
	text, _, ok := sc.DecodeTextSender(r.native)
	if ok {
		t.Fatal("DERO native whisper decoded without explicit opt-in")
	}
	sc, _ = r.deroRecv(t, r.aliceHex, true)
	text, _, ok = sc.DecodeTextSender(r.native)
	if !ok {
		t.Fatal("explicit native DERO opt-in refused the native whisper")
	}
	if text != "native dero whisper" {
		t.Fatalf("native decode text = %q", text)
	}
}

func TestDeroRecvWithoutAPinRefusesSignedAndUnsignedSenders(t *testing.T) {
	r := newDeroRig(t)
	sc, _ := r.deroRecv(t, "")
	if _, _, ok := sc.DecodeTextSender(r.fromMallory); ok {
		t.Fatal("DERO receive accepted a signed sender without an out-of-band pin")
	}
	if _, _, ok := sc.DecodeTextSender(r.native); ok {
		t.Fatal("DERO receive accepted native unsigned mail without opt-in")
	}
}

func TestControlDeroRecvNamesWhatAPinCannotCover(t *testing.T) {
	// Both directions of the residual must be stated: an armed operator must not
	// read ARMED as "everything is policed", and an unarmed one must not read the
	// generic NOT ARMED line as "pinning is a pure upgrade here".
	r := newDeroRig(t)
	for _, pin := range []string{r.aliceHex, ""} {
		_, logged := r.deroRecv(t, pin)
		lower := strings.ToLower(logged)
		if !strings.Contains(lower, "native") && !strings.Contains(lower, "non-envelope") {
			t.Fatalf("pin=%q: the dero announcement never names the state a pin "+
				"cannot cover, so the operator cannot tell what enforcement "+
				"reaches; log=%q", pin, logged)
		}
	}
}

func TestControlDeroRecvStillRefusesAForeignEnvelope(t *testing.T) {
	// The strictness of the codec itself must not have been loosened to make the
	// guard above pass: a payload addressed to somebody else still fails to open.
	r := newDeroRig(t)
	sc, _ := r.deroRecv(t, r.aliceHex)
	eve, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	foreignSend, err := secure.NewSendCodec(whisper.DeroCodec{}, eve.Priv, other.Pub)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := foreignSend.EncodeText("not addressed to bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := sc.DecodeTextSender(foreign); ok {
		t.Fatal("an envelope addressed to a different recipient decoded")
	}
}
