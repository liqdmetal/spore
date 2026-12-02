package whisper

import (
	"context"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
)

// MEASURED 2026-12-09 on C:/REPOS/spore at 61042ed.
//
// PROBE: does a receiver using `msg recv` learn that sender pinning refused an
// unpinned signer?
//
// internal/whisper/refusal.go says of RefusalUnpinned:
//
//	"This is ENFORCEMENT WORKING, not a fault and it is the one cause that must
//	 never be silent."
//
// internal/secure/codec.go says at the refusal site:
//
//	"ENFORCEMENT WORKING. This is the one refusal that must never be silent."
//
// MEASURED on the tree: `RecvChain` calls decodeTextSigned / decodePointerSigned
// and does nothing with `ok == false` but skip to the next payload. The `Codec`
// interface it is built on (whisper.go:335) exposes only DecodeText and
// DecodePointer, neither of which carries a cause, so from inside RecvChain a
// payload refused BY THE PIN and a payload that was never ours are the same
// event: both are simply absent from the output channel.
//
// `msg recv` (cmd/spore/main.go:1237) ranges over that channel and prints only
// delivered messages. Measured: zero occurrences of "refus" in the whole msgRecv
// body. So a user who runs `spore msg recv -pin <alice>` and receives mail from
// Mallory sees NOTHING AT ALL -- not an error, not a count, not a line. The
// mailbox subcommands do better (durable refusals.json plus a `mailbox list`
// line) but `msg recv` is the receive path docs/SENDER_AUTH.md tells a user to
// run for evm|xmr|solana.
//
// This test is the probe. It FAILS while the silence is there, and it must pass
// only when a refusal reaches the caller with its cause named.

// pinRefusingCodec is a codec whose signature verification SUCCEEDS and which
// then refuses the payload by pin policy. It reports the cause through the
// RefusalExplainer interface, which is exactly what a real armed
// secure.Codec does. It deliberately is NOT a DeroCodec: the point is a payload
// that the codec inspected and refused, not one it could not parse.
type pinRefusingCodec struct {
	cause RefusalCause
}

func (c pinRefusingCodec) EncodeText(text string) (chain.Payload, error) {
	return chain.Payload([]byte(text)), nil
}
func (c pinRefusingCodec) EncodePointer(ephPub, bodyCID [32]byte) (chain.Payload, error) {
	return chain.Payload{}, nil
}
func (c pinRefusingCodec) DecodeText(p chain.Payload) (string, bool) { return "", false }
func (c pinRefusingCodec) DecodePointer(p chain.Payload) (ephPub, bodyCID [32]byte, ok bool) {
	return ephPub, bodyCID, false
}
func (c pinRefusingCodec) TextRefusalCause(p chain.Payload) RefusalCause { return c.cause }

// onePayloadChain hands back a single incoming payload exactly once.
type onePayloadChain struct{ payload chain.Payload }

func (c *onePayloadChain) Name() string                                { return "probe" }
func (c *onePayloadChain) Address(ctx context.Context) (string, error) { return "probe", nil }
func (c *onePayloadChain) Height(ctx context.Context) (uint64, error)  { return 1, nil }
func (c *onePayloadChain) PostPayload(ctx context.Context, to string, p chain.Payload, amt uint64) (chain.PostResult, error) {
	return chain.PostResult{}, nil
}
func (c *onePayloadChain) ListIncoming(ctx context.Context, minHeight uint64) ([]chain.Incoming, error) {
	out := []chain.Incoming{{TxID: "tx-1", TopoHeight: 1, Sender: "mallory", Payload: c.payload}}
	// Deliver once: after the first poll the chain is empty, so the test can
	// observe a quiet receiver rather than a repeating one.
	if minHeight > 0 {
		return nil, nil
	}
	return out, nil
}

// TestProbeAnUnpinnedRefusalReachesTheReceiver is the load-bearing arm.
func TestProbeAnUnpinnedRefusalReachesTheReceiver(t *testing.T) {
	mc := &onePayloadChain{payload: chain.Payload([]byte("forged-looking"))}
	codec := pinRefusingCodec{cause: RefusalUnpinned}

	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()

	var observed []RefusalCause
	opts := chain.WatchOpts{MinHeight: 0, Interval: 20 * time.Millisecond}
	ch, errc, _ := RecvChainObservingRefusals(ctx, mc, codec, opts, func(c RefusalCause) {
		observed = append(observed, c)
	})

	// Drain both channels; the receiver must go quiet on its own.
	for ch != nil || errc != nil {
		select {
		case _, ok := <-ch:
			if !ok {
				ch = nil
			}
		case _, ok := <-errc:
			if !ok {
				errc = nil
			}
		case <-ctx.Done():
			ch, errc = nil, nil
		}
	}

	if len(observed) != 1 {
		t.Fatalf("observed %d refusal(s), want exactly 1: a receiver whose pin refused "+
			"a signer was told nothing, so \"enforcement is working\" and \"nobody wrote "+
			"to me\" are the same event on this path", len(observed))
	}
	if observed[0] != RefusalUnpinned {
		t.Fatalf("observed cause %q, want %q", observed[0], RefusalUnpinned)
	}
}

// TestProbeADecodedMessageIsNotReportedAsARefusal guards the other direction:
// the observer must fire on refusals only, never on delivered mail, or the fix
// would trade silence for noise.
func TestProbeADecodedMessageIsNotReportedAsARefusal(t *testing.T) {
	mc := &mockChain{addr: "mockaddr"}
	codec := DeroCodec{}
	if _, err := SendChain(context.Background(), mc, codec, "bob", "hello"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()

	var refusals int
	ch, _, _ := RecvChainObservingRefusals(ctx, mc, codec,
		chain.WatchOpts{MinHeight: 0, Interval: 20 * time.Millisecond},
		func(RefusalCause) { refusals++ })

	// Collect for a BOUNDED window rather than waiting for the channel to close.
	// My first draft looped until `ch` closed and treated ctx.Done as failure;
	// RecvChain's goroutine returns ON ctx.Done too, so both cases became ready at
	// once and the arm reported a timeout over a correct result (delivered=1,
	// refusals=0). The measurement here is what was OBSERVED, not how the goroutine
	// exited.
	delivered := 0
	deadline := time.After(400 * time.Millisecond)
collect:
	for {
		select {
		case m := <-ch:
			if m.Text == "hello" {
				delivered++
			}
		case <-deadline:
			break collect
		}
	}
	if delivered != 1 {
		t.Fatalf("delivered %d message(s), want 1", delivered)
	}
	if refusals != 0 {
		t.Fatalf("%d refusal(s) reported for a cleanly delivered message: the observer "+
			"must fire on refusals only, or the fix trades silence for noise", refusals)
	}
}
