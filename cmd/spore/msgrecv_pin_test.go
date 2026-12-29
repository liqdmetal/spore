package main

// T1 sender authentication for `spore msg recv`.
//
// THE GAP. docs/SENDER_AUTH.md:31 tells the user "once the recipient pins their
// contacts' sig keys, unpinned senders' mail never decodes", and the usage block
// documents `spore msg recv -chain evm|xmr|solana` as the receive path for those
// chains. The previous commit armed sender pinning for `mailbox run` and
// `mailbox host`. `msg recv` reaches the SAME library through secureRecvCodec and
// registered no -pin flag and no arming call at all, so a user following the
// documented receive path could not arm sender authentication: the promise held
// for the mailbox subcommands and for the library, and not for this path.
//
// STRUCTURE. Every assertion drives secureRecvCodec -- the function the shipped
// binary calls -- and then measures the CONSEQUENCE a user can observe: does a
// given sender's mail decode. Nothing here names armPins, pinsFromFlags or any
// other symbol the fix adds, so every case COMPILES on the pre-fix tree and the
// guards fail there by BEHAVIOUR rather than by a missing symbol. The -pin flag
// is registered with the plain standard-library API, exactly as a pre-fix tree
// would accept it, because the reader takes the value out of
// Lookup("pin").Value.String() rather than requiring a particular flag type.

import (
	"flag"
	"os"
	"os/exec"
	"testing"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// recvCodec builds the receive codec the SHIPPED `msg recv` builds for the given
// chain, with our key always set (an empty -key returns the bare inner codec and
// would measure nothing), and reports whether alice's message survives it.
func (r pinRig) recvDecodes(t *testing.T, chainType, pin string) bool {
	t.Helper()
	return r.recvDecodesPayload(t, chainType, pin, r.payload)
}

// recvDecodesPayload is recvDecodes over an explicit payload, so a control can
// feed a chain-native message rather than the CanonicalCodec envelope.
func (r pinRig) recvDecodesPayload(t *testing.T, chainType, pin string, payload []byte) bool {
	t.Helper()
	fs := flag.NewFlagSet("msg recv", flag.ContinueOnError)
	fs.String("chain", chainType, "chain backend")
	fs.String("key", "", "our spore priv key (64 hex) to decrypt E2E messages")
	fs.String("pin", "", "pin a sender's Ed25519 signing key")
	fs.Bool("allow-unauthenticated-dero", false, "explicit unsigned DERO compatibility opt-in")
	if err := fs.Set("key", hexOf(r.mailbox.Key())); err != nil {
		t.Fatalf("set key: %v", err)
	}
	if pin != "" {
		if err := fs.Set("pin", pin); err != nil {
			t.Fatalf("set pin: %v", err)
		}
	}
	codec := secureRecvCodec(fs, chainType)
	sc, ok := codec.(*secure.Codec)
	if !ok {
		t.Fatalf("secureRecvCodec returned %T, want *secure.Codec on this chain", codec)
	}
	_, _, ok = sc.DecodeTextSender(payload)
	return ok
}

// ------------------------------------------------------------------ guards --
// Each fails on the pre-fix tree because the pin never reached the codec, so
// alice's mail arrived despite the operator naming a different key.

func TestMsgRecvRefusesAMessageFromAnUnpinnedSender(t *testing.T) {
	r := newPinRig(t)
	if r.recvDecodes(t, "evm", r.hexOther) {
		t.Fatal("`msg recv -chain evm -pin <a DIFFERENT key>` still decoded this sender's mail: " +
			"the documented receive path cannot arm sender authentication, so a user who " +
			"pinned a contact still accepts mail signed by anyone")
	}
}

// TestMsgRecvMalformedPinIsFatal proves the malformed case is a REFUSAL, not a
// shrug. secure.Codec.Pin leaves its list UNCHANGED on a malformed value and
// returns ErrBadPin, and an unarmed list still accepts any VALID signature -- so
// continuing past that error would run the receiver in the documented un-pinned
// mode while the operator believes a trust anchor is armed, making every "from X"
// honest-looking and unenforced. log.Fatal ends the process, so this runs a
// child: exit 0 means the malformed pin was silently ignored.
func TestMsgRecvMalformedPinIsFatal(t *testing.T) {
	if os.Getenv("SPORE_MSGRECV_PIN_CHILD") == "1" {
		priv, err := crypto.GenerateKey()
		if err != nil {
			os.Exit(2)
		}
		fs := flag.NewFlagSet("msg recv", flag.ContinueOnError)
		fs.String("chain", "evm", "chain backend")
		fs.String("key", "", "our spore priv key")
		fs.String("pin", "", "pin a sender's signing key")
		if err := fs.Set("key", hexOf(priv.Priv)); err != nil {
			os.Exit(2)
		}
		if err := fs.Set("pin", "not-a-key"); err != nil {
			os.Exit(2)
		}
		_ = secureRecvCodec(fs, "evm")
		os.Exit(0) // reached only if the malformed pin was silently ignored
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestMsgRecvMalformedPinIsFatal$")
	cmd.Env = append(os.Environ(), "SPORE_MSGRECV_PIN_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("a malformed -pin started the receiver anyway (child exit 0): "+
			"the operator would run unauthenticated while believing a key was pinned\n%s", out)
	}
}

// ---------------------------------------------------------------- controls --
// These must pass on BOTH trees. They bound the guards above: a "fix" that
// refused everything, that armed a pin nobody asked for, or that broke the DERO
// legacy path, fails here.

func TestControlMsgRecvDecodesThePinnedSender(t *testing.T) {
	// An arming that rejects the pinned contact is the worst failure available
	// here: the user did exactly what the doc says and lost their mail.
	r := newPinRig(t)
	if !r.recvDecodes(t, "evm", r.hexAlice) {
		t.Fatal("`msg recv` that pinned alice's OWN key refused alice's mail")
	}
}

func TestMsgRecvWithoutAPinRefusesSignedSender(t *testing.T) {
	r := newPinRig(t)
	if r.recvDecodes(t, "evm", "") {
		t.Fatal("msg recv accepted a signed sender without an out-of-band pin")
	}
}

func TestMsgRecvDeroNativeRequiresExplicitOptIn(t *testing.T) {
	// DERO receive runs NewRecvCodecLegacy because its native point-to-point
	// payload encryption is the secrecy layer there, so NON-ENVELOPE whispers
	// still decode. Arming a pinned list on that path would refuse legitimate
	// mail while the operator believed every message had been authenticated --
	// the same defect as an unread halt flag, pointing the other way. The fix
	// warns and does not arm, so a pin here must not cost the user their mail.
	//
	// THE PAYLOAD MUST BE A DERO-NATIVE ONE. My first version of this control
	// reused the CanonicalCodec envelope from the rig and then decoded it with
	// the DERO inner codec, so it reported "refused" for a reason that has
	// nothing to do with pins at all -- an inner-codec mismatch. A control that
	// fails for an unrelated reason measures nothing about the change.
	payload, err := whisper.DeroCodec{}.EncodeText("native dero mail")
	if err != nil {
		t.Fatalf("DeroCodec.EncodeText: %v", err)
	}
	r := newPinRig(t)
	if r.recvDecodesPayload(t, "dero", r.hexOther, payload) {
		t.Fatal("DERO native unsigned whisper decoded without explicit opt-in")
	}
	fs := flag.NewFlagSet("msg recv", flag.ContinueOnError)
	fs.String("key", "", "key")
	fs.String("pin", "", "pin")
	fs.Bool("allow-unauthenticated-dero", false, "opt in")
	_ = fs.Set("key", hexOf(r.mailbox.Key()))
	_ = fs.Set("allow-unauthenticated-dero", "true")
	codec := secureRecvCodec(fs, "dero").(*secure.Codec)
	if _, _, ok := codec.DecodeTextSender(payload); !ok {
		t.Fatal("explicit DERO unsigned opt-in did not admit native whisper")
	}
}
