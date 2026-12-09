package mailbox

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/longmsg"
	"github.com/liqdmetal/spore/internal/whisper"
)

// A RE-POSTED BODY'S SECOND ON-CHAIN SLOT WAS NEVER COMPOSTED.
//
// Roadmap P0-5 states the compost bar in the product's own words: "the 'messages
// rot' claim must be true, including the things you write to disk for
// convenience." The chain half of that claim is the BurnKey slot: an EVM/Solana
// mailbox slot holds a POINTER to a body that lives off-chain, and "burn" erases
// that slot once the recipient holds the body. Nothing should live on a chain
// longer than it takes the recipient to read it.
//
// MEASURED 2026-12-22 at 59eebef5 on DESKTOP-V52NF2O by driving the real
// RunScanner with AutoBurn armed over ONE body referenced by TWO pointer payloads
// (tx-first/slot-first and tx-second/slot-second) -- exactly what a sender whose
// post looked stuck produces, and what a relay re-announcement or a reorg
// surfaces:
//
//	stored=1  burns=[slot-first]
//
// The message was delivered and one slot rotted. The second pointer's slot was
// left on chain for ever, still naming a body the recipient already holds, and
// no reaper can ever find it: a BurnKey slot is erased by a burn, not by a TTL.
//
// WHY IT HAPPENED. `receiveLong` correctly refuses to store a body it already
// holds:
//
//	if m.log.Has(keyOf(Message{CID: cid})) {
//		return nil, nil // already delivered this body
//	}
//
// and both production burn sites read "Deliver returned no messages" as the ONE
// fact "this payload is not ours":
//
//	RunScanner  (cmd/spore/mailboxcmd.go drives it)  if len(msgs) > 0 { burn }
//	ScanHub     (cmd/spore/mailboxhost.go drives it)  if len(msgs) == 0 { return }
//
// Those are opposite outcomes with opposite remedies. "Not ours" must never burn:
// the slot belongs to whoever CAN read it, and erasing it destroys their mail.
// "Ours, already held" must burn: the body is durably in this mailbox's log, so
// the remaining copy on chain is the scrap the compost promise is about. Collapsed
// into one return value, the safe half won and the honest half was lost.
//
// WHAT THIS FILE ADDS AND WHAT IT DELIBERATELY DOES NOT.
//
// It adds a named outcome rather than a third return value, because `Deliver`'s
// signature is what the package's pre-fix overlay controls compile against: a
// signature change makes every control in this package die of a BUILD error, and
// a control that dies of a build error has measured nothing (measured here three
// times on the retention pins). `Deliver` keeps its exact signature and becomes a
// thin wrapper; the richer answer lives in `deliverOutcome`.
//
// ACCEPTED IS NOT "STORED A NEW ROW". The distinction that matters to a burner is
// "is this body durably mine", not "did this pass write". Both are true for a
// first delivery and only the first is true for a re-post, and it is the first
// that decides whether the chain copy is scrap.
//
// A FAILED FETCH IS STILL NOT ACCEPTED. This is the half that must not regress:
// `f4835f4` fixed a burn that fired BEFORE an asynchronous fetch, so a transient
// 503 erased the sender's copy while the recipient's did not yet exist. An error
// leaves `accepted` false and the burn sites skip, so the slot survives for the
// next poll. Pinned by `TestABurnedSlotMustFollowTheDelivery`, which still has to
// pass unchanged.

type deliverOutcome struct {
	// msgs are the messages this pass STORED, in append order. Empty for a
	// payload that is not ours, and empty for a re-post of a body already held.
	msgs []Message
	// accepted means the payload decoded as ours AND its body is durably in
	// this mailbox's log. It is the only field a burner may gate on.
	accepted bool
	// alreadyHeld means accepted, but this pass stored nothing new because the
	// body was already delivered under an earlier pointer. It is recorded rather
	// than folded into `accepted` so a caller can tell "one delivery happened
	// just now" from "the body was already here"; the burn decision is the same
	// for both, but an operator surface is not.
	alreadyHeld bool
}

// deliverOutcome decodes one incoming on-chain payload with codec and, if it is a
// pointer-whisper, fetches + verifies + decrypts the long body via fetch and
// stores the plaintext durably. It is the real implementation behind `Deliver`.
//
// A body that is burned (store- or deadline-expired) yields an error and is NOT
// stored, and the error is what keeps a slot intact: the caller never reaches the
// burn.
func (m *Mailbox) deliverOutcome(ctx context.Context, inc chain.Incoming, codec whisper.Codec, fetch FetchFunc) (deliverOutcome, error) {
	text, sigPub, textCause := decodeTextCause(codec, inc.Payload)
	if textCause == whisper.RefusalNone {
		msg := Message{
			Kind:         "text",
			TxID:         inc.TxID,
			Sender:       inc.Sender,
			SenderSigPub: encodeSigPub(sigPub),
			TopoHeight:   inc.TopoHeight,
			ReceivedAt:   time.Now().Unix(),
			Size:         len(text),
			Text:         text,
		}
		msg.NoEnvelope = envelopeFacts(codec, inc.Payload)
		m.sanitize(&msg)
		// Read before Add: Add treats a repeat as a success, so afterwards the
		// log cannot say whether this record was already there.
		had := m.log.Has(keyOf(msg))
		if err := m.log.Add(msg); err != nil {
			return deliverOutcome{}, err
		}
		// A HELD TEXT WHISPER IS NOT RE-ANNOUNCED, for the reason the long
		// path already states in receiveLongOutcome: `RunScanner` feeds every
		// returned message to the notify callback, and a restart re-scans the
		// txs it has already seen. MEASURED 2026-12-09 at d616d7e by driving
		// the real deliverOutcome twice over one canonical text payload:
		//
		//	first  msgs=1 accepted=true  alreadyHeld=false
		//	re-post msgs=1 accepted=true  alreadyHeld=true
		//
		// so the recipient was told about the same whisper twice on the one
		// path the product exists to run. The long branch was fixed for this
		// in a21c127 and the text branch kept returning the record; the store
		// is unchanged either way (one row), only the announcement differs.
		//
		// `accepted` stays TRUE: the body is durably ours, so a burner must
		// still compost the slot. The two facts a caller needs are separate.
		stored := []Message{msg}
		if had {
			stored = nil
		}
		return deliverOutcome{msgs: stored, accepted: true, alreadyHeld: had}, nil
	}
	eph, cid, ptrSigPub, ptrCause := decodePointerCause(codec, inc.Payload)
	if ptrCause == whisper.RefusalNone {
		msgs, held, err := m.receiveLongOutcome(ctx, inc, &longmsg.Pointer{EphemeralPub: eph, CID: cid}, ptrSigPub, fetch, codec)
		if err != nil {
			return deliverOutcome{}, err
		}
		return deliverOutcome{msgs: msgs, accepted: true, alreadyHeld: held}, nil
	}
	// ONE payload is ONE refusal. Both passes run unwrapSenderCause over the
	// same bytes, so they normally agree; when they do not, prefer the pass that
	// got past the envelope and only failed at the inner codec, because that is
	// the more specific fact about these bytes.
	m.recordRefusal(refusalToRecord(textCause, ptrCause))
	return deliverOutcome{}, nil
}

// receiveLongOutcome is receiveLong with the "already delivered this body" case
// NAMED instead of returning the same empty result as "not ours".
//
// The second return says this pass found the body already in the log and stored
// nothing. The msgs it returns stay EMPTY on purpose: `Deliver`'s callers feed
// every returned message to a notify callback, and re-announcing mail the
// recipient was already told about is the defect fixed in `a21c127`.
func (m *Mailbox) receiveLongOutcome(ctx context.Context, inc chain.Incoming, ptr *longmsg.Pointer, sigPub []byte, fetch FetchFunc, codec whisper.Codec) ([]Message, bool, error) {
	cid := hex.EncodeToString(ptr.CID[:])
	if m.log.Has(keyOf(Message{CID: cid})) {
		return nil, true, nil // already delivered this body
	}
	// longmsg.ReceiveBody enforces ptr.BurnDeadline (burned -> error) and the
	// CID == sha256(body) integrity gate before decryption.
	plain, err := m.ep.ReceiveBody(ptr, adaptFetch(ctx, fetch))
	if err != nil {
		return nil, false, err
	}
	msg := Message{
		Kind:         "long",
		CID:          cid,
		TxID:         inc.TxID,
		Sender:       inc.Sender,
		SenderSigPub: encodeSigPub(sigPub),
		TopoHeight:   inc.TopoHeight,
		ReceivedAt:   time.Now().Unix(),
		BurnDeadline: int64(ptr.BurnDeadline),
		Size:         len(plain),
		Text:         string(plain),
	}
	msg.NoEnvelope = envelopeFacts(codec, inc.Payload)
	m.sanitize(&msg)
	if err := m.log.Add(msg); err != nil {
		return nil, false, err
	}
	return []Message{msg}, false, nil
}
