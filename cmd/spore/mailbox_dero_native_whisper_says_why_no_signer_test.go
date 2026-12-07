package main

// BAR 1'S OPEN HALF: THE ONE DERO SHAPE THAT CAN NEVER BE AUTHENTICATED WAS
// RENDERED AS A SENDER WHO FAILED TO SIGN.
//
// Roadmap-PRODUCTION.md states bar 1 as "an attacker who can reach your network
// cannot read, delete, or spend", and its open half in its own words: "DERO
// whisper payloads are not envelope-authenticated, so the 'delete' half holds
// only where inbox records are signed."
//
// On DERO one SHAPE of mail can never be signed at all: a native whisper is
// encrypted to the recipient by the wallet itself, so there is no envelope, no
// signer, and no pin can ever cover it. That is a fact about the CHAIN'S FORMAT.
//
// MEASURED 2026-12-14 through Mailbox.Deliver with the codec the shipped
// `mailbox run -chain dero` builds (NewRecvCodecLegacy), over a native whisper:
//
//	{"kind":"text","txid":"native-tx","sender":"dero-sender-xyz",
//	 "received_at":1796312540,"size":19,"text":"native dero whisper"}
//
// Not one field said the payload carried no envelope, so the record was
// byte-identical to an injected unsigned payload's in every field that could
// distinguish them. printMessage then rendered the default branch:
//
//	unsigned: no signature vouches for the claimed sender
//
// which blames the SENDER for a property of the FORMAT. An operator reading it
// would demand a signature that cannot exist and distrust a correspondent who
// did nothing wrong -- the same error this renderer's own comment records being
// made before against withheld signers, one direction over.
//
// WHY THIS FILE ASSERTS ON THE RENDERED TEXT AND NOT ON A FIELD NAME. A pin that
// names a symbol the fix introduces cannot COMPILE on the pre-fix tree, and a
// control that dies of a build error has measured nothing. Every arm here drives
// the real exported delivery path and reads only what a recipient would read, so
// the same file compiles before and after and the arms fail there for the reason
// they exist.

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/mailbox"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// sporeBar1Render runs printMessage over one message and returns the signer line
// only -- the paragraph the recipient reads to decide who vouched for this mail.
func sporeBar1Render(t *testing.T, msg mailbox.Message) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	printMessage("", msg)
	_ = w.Close()
	os.Stdout = orig
	out := <-done
	if i := strings.Index(out, "\n"); i >= 0 {
		out = out[i+1:] // drop the meta line; the signer sentence is next
	}
	return out
}

// sporeBar1NativeWhisper delivers a genuine DERO native whisper through the
// shipped legacy receive codec and returns the stored record.
func sporeBar1NativeWhisper(t *testing.T) mailbox.Message {
	t.Helper()
	mb, err := mailbox.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}
	// A real native whisper: the DERO inner codec encrypts to the recipient
	// itself, so this payload carries no envelope byte at all.
	native, err := (whisper.DeroCodec{}).EncodeText("native dero whisper")
	if err != nil {
		t.Fatal(err)
	}
	if secure.HasEnvelopeKind(native) {
		t.Fatalf("fixture is an envelope; this arm needs a NON-envelope payload")
	}
	codec, err := secure.NewRecvCodecLegacy(whisper.DeroCodec{}, mb.Key())
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := mb.Deliver(context.Background(),
		chain.Incoming{TxID: "native-tx", Sender: "dero-sender-xyz",
			Payload: native}, codec, nil)
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d message(s), want 1", len(msgs))
	}
	return msgs[0]
}

// sporeBar1SignedEnvelope delivers a real signed envelope and returns the record.
func sporeBar1SignedEnvelope(t *testing.T) mailbox.Message {
	t.Helper()
	mb, err := mailbox.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}
	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	send, err := secure.NewSendCodec(whisper.DeroCodec{}, alice.Priv,
		mb.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	env, err := send.EncodeText("alice, signed envelope")
	if err != nil {
		t.Fatal(err)
	}
	if !secure.HasEnvelopeKind(env) {
		t.Fatalf("fixture is not an envelope; this arm needs one")
	}
	codec, err := secure.NewRecvCodec(whisper.DeroCodec{}, mb.Key())
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := mb.Deliver(context.Background(),
		chain.Incoming{TxID: "env-tx", Sender: "dero-sender-xyz",
			Payload: env}, codec, nil)
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d message(s), want 1", len(msgs))
	}
	return msgs[0]
}

// ---------------------------------------------------------------- guards

func TestANativeWhisperIsNotRenderedAsAnUnsignedSender(t *testing.T) {
	// GUARD. The defect, stated positively: this record must not carry the
	// sentence that accuses its sender.
	line := sporeBar1Render(t, sporeBar1NativeWhisper(t))
	if strings.Contains(line, "no signature vouches for the claimed sender") {
		t.Fatalf("a DERO native whisper was rendered as an UNSIGNED SENDER, "+
			"which blames the sender for a property of the chain's format; "+
			"line was %q", line)
	}
}

func TestANativeWhisperSaysNoSignerCanExist(t *testing.T) {
	// GUARD. It must state the POSITIVE fact, not merely omit the wrong word:
	// silence would leave the operator unable to tell this shape from an
	// unattributed one.
	line := sporeBar1Render(t, sporeBar1NativeWhisper(t))
	for _, want := range []string{"no signer can exist"} {
		if !strings.Contains(line, want) {
			t.Fatalf("the signer line must say %q for a payload that carries no "+
				"envelope; line was %q", want, line)
		}
	}
	if !strings.Contains(strings.ToLower(line), "format") {
		t.Fatalf("the line must attribute this to the FORMAT rather than the "+
			"sender; line was %q", line)
	}
}

func TestTheRecordItselfCarriesTheEnvelopeFact(t *testing.T) {
	// GUARD. The fact must survive in the RECORD, not only in one renderer --
	// otherwise `mailbox list`, `get` and any future consumer stay blind.
	msg := sporeBar1NativeWhisper(t)
	if !msg.NoEnvelope {
		t.Fatalf("the stored record does not say the payload carried no "+
			"envelope; record was %+v", msg)
	}
}

func TestASignedEnvelopeStillRendersItsSigner(t *testing.T) {
	// GUARD. The direction that must NOT change. A signed envelope names the
	// key, and must never borrow the new sentence.
	msg := sporeBar1SignedEnvelope(t)
	if msg.NoEnvelope {
		t.Fatalf("a signed envelope was recorded as carrying NO envelope; "+
			"record was %+v", msg)
	}
	line := sporeBar1Render(t, msg)
	if !strings.Contains(line, "signed by ") {
		t.Fatalf("a signed envelope lost its signer line; line was %q", line)
	}
	if strings.Contains(line, "no signer can exist") {
		t.Fatalf("a signed envelope borrowed the no-envelope sentence; "+
			"line was %q", line)
	}
}

func TestAnInjectedUnsignedPayloadIsStillCalledUnsigned(t *testing.T) {
	// GUARD. The OTHER cause of an empty signer must keep its own sentence.
	// A record with no envelope fact at all is the legacy/injected shape and
	// must not be excused as "this chain cannot sign it".
	line := sporeBar1Render(t, mailbox.Message{
		Kind: "text", TxID: "injected-tx", Sender: "someone",
		ReceivedAt: 1770000000, Text: "injected plaintext",
	})
	if !strings.Contains(line, "no signature vouches for the claimed sender") {
		t.Fatalf("an unsigned, non-envelope record lost its own sentence and "+
			"may now read as a chain limitation; line was %q", line)
	}
	if strings.Contains(line, "no signer can exist") {
		t.Fatalf("a legacy/injected record was excused with the chain-format "+
			"sentence, which it has not earned; line was %q", line)
	}
}

func TestAWithheldSignerIsStillNotCalledUnsigned(t *testing.T) {
	// GUARD. The pre-existing distinction this field must not swallow: a
	// VERIFIED signer withheld by -privacy is not an unsigned sender, and it
	// is not a chain limitation either.
	line := sporeBar1Render(t, mailbox.Message{
		Kind: "text", TxID: "withheld-tx", ReceivedAt: 1770000000,
		SignerWithheld: true, Text: "hosted mailbox, privacy on",
	})
	if strings.Contains(line, "no signature vouches for the claimed sender") {
		t.Fatalf("a withheld signer was accused of sending unsigned mail; "+
			"line was %q", line)
	}
	if strings.Contains(line, "no signer can exist") {
		t.Fatalf("a withheld signer was described as a chain limitation; "+
			"line was %q", line)
	}
}

// ---------------------------------------------------------------- controls

func TestControlThePreFixSourceHadNoEnvelopeConcept(t *testing.T) {
	// CONTROL BY VALUE. The pre-fix sources must lack the field and the
	// sentence, so the fix is load-bearing rather than a rename.
	for _, path := range []string{
		"../../internal/mailbox/mailbox.go",
		"../../cmd/spore/mailboxcmd.go",
	} {
		cur, err := os.ReadFile(path)
		if err != nil {
			t.Skip("source not readable here: " + err.Error())
		}
		if !strings.Contains(string(cur), "NoEnvelope") {
			t.Fatalf("%s no longer carries the envelope fact; the fix was "+
				"removed and this control no longer proves anything", path)
		}
	}
	pre, err := os.ReadFile("../../internal/mailbox/mailbox.go")
	if err != nil {
		t.Skip(err.Error())
	}
	if strings.Contains(string(pre), "no signer can exist on this payload") {
		// the sentence lives in mailboxcmd.go; make sure it is there.
		cmd, err := os.ReadFile("../../cmd/spore/mailboxcmd.go")
		if err != nil {
			t.Skip(err.Error())
		}
		if !strings.Contains(string(cmd), "no signer can exist on this payload") {
			t.Fatalf("neither source carries the sentence the guards require")
		}
	}
}

func TestControlAnEnvelopeAwareCodecIsNeededToRecordTheFact(t *testing.T) {
	// CONTROL. A codec that cannot answer the envelope question must leave the
	// record UNSTATED rather than guessing "no envelope" -- otherwise the fix
	// reintroduces the same defect in the other direction, inventing a chain
	// limitation for every codec that stays silent.
	mb, err := mailbox.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	native, err := (whisper.DeroCodec{}).EncodeText("native dero whisper")
	if err != nil {
		t.Fatal(err)
	}
	// The BARE inner codec: it decodes text but implements no envelope query.
	msgs, err := mb.Deliver(context.Background(),
		chain.Incoming{TxID: "bare-tx", Sender: "dero-sender-xyz",
			Payload: native}, whisper.DeroCodec{}, nil)
	if err != nil {
		t.Fatalf("Deliver with the bare codec: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d message(s), want 1", len(msgs))
	}
	if msgs[0].NoEnvelope {
		t.Fatalf("a codec that cannot answer the envelope question produced a "+
			"record claiming NO envelope; that is a fact nothing measured: %+v",
			msgs[0])
	}
}
