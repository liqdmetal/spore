package main

// P1-4: "the default path must be E2."
//
// THE GAP. `secureRecvCodec` returns the bare inner codec when -key is absent.
// On evm, solana and xmr that inner codec is whisper.CanonicalCodec, so a
// payload carrying plain text decodes as a delivered message: the documented
// receive path is NOT end-to-end encrypted by default, and the operator was
// told nothing. MEASURED on the pre-fix tree (probe over the real function):
//
//	chain=evm    no-key recv: plaintext_decodes=true text="attacker controlled text"
//	chain=solana no-key recv: plaintext_decodes=true text="attacker controlled text"
//	chain=xmr    no-key recv: plaintext_decodes=true text="attacker controlled text"
//
// A person who lost or forgot their -key therefore read unauthenticated
// plaintext while believing they were reading E2 mail, and nothing anywhere in
// the output said otherwise. DERO is genuinely different: its native
// point-to-point payload encryption is the secrecy layer there, so the plain
// codec on that chain is not a fallback.
//
// WARN, NOT REFUSE. Mail already sent in this shape is legitimate and a
// refusal bricks the only way to read it; the defect was the silence. The
// controls below bound the warning from both sides so it cannot decay into
// "warn always" or "refuse".
//
// STRUCTURE. Every assertion drives secureRecvCodec -- the function the shipped
// binary calls -- and reads only the standard library's log output. Nothing
// here names a symbol the fix adds, so every case COMPILES on the pre-fix tree
// and the guards fail there by BEHAVIOUR.

import (
	"bytes"
	"flag"
	"log"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/whisper"
)

// recvUnderCapture runs secureRecvCodec with the given -key value on chain, and
// returns the codec plus everything the standard logger wrote meanwhile.
func recvUnderCapture(t *testing.T, chainType, keyHex string) (whisper.Codec, string) {
	t.Helper()
	fs := flag.NewFlagSet("msg recv", flag.ContinueOnError)
	fs.String("key", "", "our spore priv key")
	fs.String("pin", "", "pin a sender's signing key")
	if keyHex != "" {
		if err := fs.Set("key", keyHex); err != nil {
			t.Fatalf("set key: %v", err)
		}
	}
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)
	codec := secureRecvCodec(fs, chainType)
	return codec, buf.String()
}

// publicChains are the chains where the inner codec is plaintext, so a missing
// -key is a silent downgrade rather than a native-encryption path.
var publicChains = []string{"evm", "solana", "xmr"}

// ------------------------------------------------------------------ guards --

// Fails on the pre-fix tree, which logged nothing at all here.
func TestMsgRecvNoKeyWarnsThatItIsPlaintextOnPublicChains(t *testing.T) {
	for _, chainName := range publicChains {
		_, out := recvUnderCapture(t, chainName, "")
		if out == "" {
			t.Fatalf("chain %s with no -key started a plaintext receiver silently: "+
				"the operator would read unauthenticated plain text believing it "+
				"was E2 mail", chainName)
		}
		lower := strings.ToLower(out)
		if !strings.Contains(lower, "plaintext") {
			t.Errorf("chain %s: warning does not say the receiver is plaintext: %q",
				chainName, out)
		}
		if !strings.Contains(lower, "key") {
			t.Errorf("chain %s: warning does not tell the operator about -key: %q",
				chainName, out)
		}
	}
}

// The warning has to name WHICH chain it is on, or an operator running several
// receivers cannot tell which one is exposed.
func TestMsgRecvNoKeyWarningNamesTheChain(t *testing.T) {
	for _, chainName := range publicChains {
		_, out := recvUnderCapture(t, chainName, "")
		if !strings.Contains(out, chainName) {
			t.Errorf("chain %s: warning does not name the chain: %q", chainName, out)
		}
	}
}

// Unauthenticated is a distinct loss from unencrypted: the no-key receiver also
// verifies no sender signature, which is the T1 property.
func TestMsgRecvNoKeyWarningSaysNoSenderIsVerified(t *testing.T) {
	_, out := recvUnderCapture(t, "evm", "")
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "signature") && !strings.Contains(lower, "authenticat") {
		t.Errorf("warning says the payload is plaintext but not that no sender is "+
			"verified, so it understates the loss: %q", out)
	}
}

// ---------------------------------------------------------------- controls --
// These must pass on BOTH trees. They bound the guards above: a "fix" that
// warned on every chain, warned even with a key, or refused to receive at all
// fails here.

// DERO's native payload encryption is the secrecy layer, so its no-key codec is
// not a downgrade and must stay quiet.
func TestControlDeroNoKeyReceiverStaysQuiet(t *testing.T) {
	_, out := recvUnderCapture(t, "dero", "")
	if strings.Contains(strings.ToLower(out), "plaintext") {
		t.Errorf("DERO no-key receive warns about plaintext, but DERO whisper "+
			"payloads are natively encrypted: %q", out)
	}
}

// A keyed receiver is the E2 path and must never carry this warning.
func TestControlKeyedReceiverDoesNotWarn(t *testing.T) {
	// 32 zero bytes is a well-formed key length; the codec is built, not used.
	keyHex := strings.Repeat("00", 32)
	for _, chainName := range append([]string{"dero"}, publicChains...) {
		codec, out := recvUnderCapture(t, chainName, keyHex)
		if strings.Contains(strings.ToLower(out), "plaintext") {
			t.Errorf("chain %s warned about plaintext even though -key was given: %q",
				chainName, out)
		}
		if codec == nil {
			t.Errorf("chain %s: keyed receive returned a nil codec", chainName)
		}
	}
}

// The capability is preserved on purpose: old plaintext mail still reads. The
// fix is the admission, not a refusal.
func TestControlNoKeyReceiverStillReadsPlaintextMail(t *testing.T) {
	for _, chainName := range publicChains {
		codec, _ := recvUnderCapture(t, chainName, "")
		enc, err := whisper.CanonicalCodec{}.EncodeText("old message")
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		txt, ok := codec.DecodeText(enc)
		if !ok || txt != "old message" {
			t.Errorf("chain %s no longer reads already-sent plaintext mail "+
				"(ok=%v text=%q): refusing bricks it rather than admitting it",
				chainName, ok, txt)
		}
	}
}
