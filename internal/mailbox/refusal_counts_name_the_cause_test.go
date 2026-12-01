// A mailbox must COUNT why it dropped a payload, so an armed operator can tell
// enforcement firing from an empty inbox.
//
// THE DEFECT, MEASURED at ded8ec7 with a probe before any change: an armed
// codec answered ("", nil, false) for a validly-signed envelope from an
// UNPINNED sender AND for a payload addressed to somebody else:
//
//	pinned contact (genuine)                ok=true  sigPubLen=32
//	unpinned signer (ours, refused by pin)  ok=false sigPubLen=0
//	addressed to someone else (not ours)    ok=false sigPubLen=0
//
// Deliver turned both into `return nil, nil`, so a mailbox whose operator armed
// a contact list recorded NOTHING about the mail it threw away. Bar 5's open
// half is that pinning ships unarmed; once an operator DOES arm it, silence
// read as "nobody wrote to me" rather than "an impostor was refused".
package mailbox

import (
	"context"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// armedReceiver builds an armed receiver for m plus two senders: one pinned,
// one not, and returns their signed payloads.
func armedReceiver(t *testing.T, m *Mailbox) (recv *secure.Codec, genuine, unpinned chain.Payload) {
	t.Helper()
	inner := whisper.CanonicalCodec{}

	trusted, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	impostor, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	trustedSend, err := secure.NewSendCodec(inner, trusted.Priv, m.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	impostorSend, err := secure.NewSendCodec(inner, impostor.Priv, m.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	genuine, err = trustedSend.EncodeText("from the pinned contact")
	if err != nil {
		t.Fatal(err)
	}
	pinnedContact, err := impostorSend.EncodeText("valid envelope, signer not pinned")
	if err != nil {
		t.Fatal(err)
	}

	recv, err = secure.NewRecvCodec(inner, m.Key())
	if err != nil {
		t.Fatal(err)
	}
	trustedSig, err := secure.SigPubOf(trusted.Priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := recv.Pin(trustedSig); err != nil {
		t.Fatal(err)
	}
	return recv, genuine, pinnedContact
}

func noFetch(t *testing.T) FetchFunc {
	return func(_ context.Context, _ [32]byte) ([]byte, error) {
		t.Fatal("a text whisper must not trigger a body fetch")
		return nil, nil
	}
}

func TestDeliverRecordsAnUnpinnedSenderRefusal(t *testing.T) {
	m := openMailbox(t)
	recv, _, unpinned := armedReceiver(t, m)

	// Nothing refused yet: an EMPTY map, not nil, so "no refusals" is decidable
	// rather than an absent field.
	if got := m.RefusalCounts(); got == nil {
		t.Fatal("RefusalCounts() is nil before any refusal; want an empty map")
	} else if len(got) != 0 {
		t.Fatalf("refusals before any payload = %v, want none", got)
	}

	msgs, err := m.Deliver(context.Background(),
		chain.Incoming{TxID: "tx-impostor", Sender: "chain-claim", TopoHeight: 9, Payload: unpinned},
		recv, noFetch(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Fatalf("an unpinned sender was delivered: %d message(s)", len(msgs))
	}

	got := m.RefusalCounts()
	if got[whisper.RefusalUnpinned] != 1 {
		t.Fatalf("refusals = %v, want %s:1", got, whisper.RefusalUnpinned)
	}
	// And the drop is NOT recorded as the other cause it used to be
	// indistinguishable from.
	if got[whisper.RefusalUndecryptable] != 0 {
		t.Fatalf("pin refusal counted as undecryptable too: %v", got)
	}
}

func TestDeliverRecordsNothingForADeliveredMessage(t *testing.T) {
	m := openMailbox(t)
	recv, genuine, _ := armedReceiver(t, m)

	msgs, err := m.Deliver(context.Background(),
		chain.Incoming{TxID: "tx-genuine", Sender: "chain-claim", TopoHeight: 3, Payload: genuine},
		recv, noFetch(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].Text != "from the pinned contact" {
		t.Fatalf("pinned contact not delivered: %+v", msgs)
	}
	if got := m.RefusalCounts(); len(got) != 0 {
		t.Fatalf("a delivered message recorded a refusal: %v", got)
	}
}

func TestOnePayloadIsOneRefusal(t *testing.T) {
	// Both decode passes run over the same bytes, so a payload neither pass can
	// open must be counted ONCE. Counting it twice would make an operator read
	// two impostors where one wrote.
	m := openMailbox(t)
	inner := whisper.CanonicalCodec{}
	us, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	recv, err := secure.NewRecvCodec(inner, us.Priv)
	if err != nil {
		t.Fatal(err)
	}
	// A payload from a sender encrypted to a DIFFERENT key: envelope-shaped,
	// undecryptable here, and refused by both passes.
	other, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := secure.PubKeyOf(other.Priv)
	if err != nil {
		t.Fatal(err)
	}
	send, err := secure.NewSendCodec(inner, other.Priv, otherPub)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := send.EncodeText("for somebody else")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := m.Deliver(context.Background(),
		chain.Incoming{TxID: "tx-foreign", Payload: foreign}, recv, noFetch(t)); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, n := range m.RefusalCounts() {
		total += n
	}
	if total != 1 {
		t.Fatalf("one payload counted %d time(s): %v", total, m.RefusalCounts())
	}
}
