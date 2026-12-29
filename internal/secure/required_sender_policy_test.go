package secure

import (
	"testing"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/whisper"
)

func TestRequirePinnedSenderRefusesUnknownSignerAndAcceptsPinnedSigner(t *testing.T) {
	inner := whisper.CanonicalCodec{}
	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sender, err := NewSendCodec(inner, alice.Priv, bob.Pub)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := sender.EncodeText("hello")
	if err != nil {
		t.Fatal(err)
	}
	recv, err := NewRecvCodec(inner, bob.Priv)
	if err != nil {
		t.Fatal(err)
	}
	recv.RequirePinnedSender()
	if _, _, cause := recv.DecodeTextSenderCause(payload); cause != whisper.RefusalUnpinned {
		t.Fatalf("empty required pin set cause = %q, want sender_not_pinned", cause)
	}
	aliceSig, err := SigPubOf(alice.Priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := recv.Pin(aliceSig); err != nil {
		t.Fatal(err)
	}
	if text, _, cause := recv.DecodeTextSenderCause(payload); cause != whisper.RefusalNone || text != "hello" {
		t.Fatalf("pinned sender result = (%q, %q), want (hello, none)", text, cause)
	}
}

func TestRequireSignedSenderRefusesSignerlessPayload(t *testing.T) {
	recv, err := NewRecvCodecLegacy(whisper.CanonicalCodec{}, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	recv.RequireSignedSender()
	if _, _, cause := recv.DecodeTextSenderCause([]byte("unsigned")); cause != whisper.RefusalUnsigned {
		t.Fatalf("signerless payload cause = %q, want unsigned", cause)
	}
}
