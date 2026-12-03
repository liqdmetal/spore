// Package whisper is the no-relay, no-mailbox unicast messenger: a short line
// rides directly inside a DERO transaction's encrypted payload. DERO encrypts
// every tx payload point-to-point to the recipient's wallet, so confidentiality
// is native — there is no box, no shared store, no relay. Each member only ever
// talks to their own wallet/daemon. A whisper is a real tx: it propagates to the
// recipient's node via P2P, confirms into a block, and the recipient's wallet
// surfaces it as an incoming transfer with the payload decrypted.
//
// This is the L3/L1 seam in WHISPER.md: the SAME transfer is both the mined
// anchor (L3, proven get_transfers path, ~1 block) and, when caught in the pool
// before mining by a Rust scanner on derohe-rs (L1), a ~1-2s message. The
// payload layout below is what both receivers parse.
package whisper

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/anchor"
	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/dero"
)

// Payload markers. A whisper is carried as typed Arguments in the tx payload.
// The recipient's wallet decrypts the payload automatically and hands it back
// as payload_rpc in get_transfers.
const (
	// ArgW is a version/type marker (uint).
	ArgW = "W"
	// ArgT is the message text (string). One of T or (for long/structured)
	// a hash+C pointer may be present.
	ArgT = "T"
)

// Kind marker values for ArgW.
const (
	// WhisperV1 is a plaintext short line (already private: DERO encrypts the
	// whole payload to the recipient wallet).
	WhisperV1 uint64 = 0x571 // "W" version 1
	// PointerV1 marks a pointer-whisper: the payload carries K (sender
	// ephemeral pub) + C (body CID) and NO text. The long body is fetched
	// peer-to-peer (spore-peer) and decrypted with the ephemeral pub.
	PointerV1 uint64 = 0x5710 // "W" pointer version 1
)

// MaxTextLen bounds a whisper line so the packed payload stays under DERO's
// 111-byte PAYLOAD0_LIMIT after CBOR framing. The text is one S arg; measure
// says ~90 bytes text fits comfortably. Short signaling by design.
const MaxTextLen = 80

// TextTooLong reports the max whisper length.
var ErrTooLong = errors.New("whisper: line too long")

// ParseArgsFromData parses a whisper out of the RAW payload bytes (the `data`
// field) returned by a wallet that could not decode payload_rpc (Engram chokes
// on DERO's trailing random pad via a stricter CBOR version). The payload is:
//
//	[0]      sender position byte (ignored)
//	[1..]    CBOR map { "WU": uint, "TS": text, ... } then random pad
//
// A tolerant, minimal CBOR map walker reads the two fields we care about and
// ignores everything after (the pad). Returns ok=false if it can't find a
// whisper marker.
func ParseArgsFromData(data []byte) (text string, ok bool) {
	if len(data) < 2 {
		return "", false
	}
	i := 1 // skip sender-position byte
	// expect map head: a0..bf (map, n<=31) or 0xb8/0xb9 etc for larger
	if len(data) <= i || data[i]&0xe0 != 0xa0 {
		return "", false
	}
	i++
	// we don't strictly need the map count; walk key->value pairs tolerantly
	var kindV, seenW, seenT bool
	var v uint64
	var t string
	for i+1 < len(data) {
		// read a key (text string head)
		ki := i
		keyBytes, ni, okk := cborText(data, ki)
		if !okk {
			break
		}
		key := string(keyBytes)
		i = ni
		if i >= len(data) {
			break
		}
		switch key {
		case "WU": // uint
			val, ni2, okv := cborUint(data, i)
			if !okv {
				return "", false
			}
			v = val
			i = ni2
			seenW = true
			if seenW && seenT {
				kindV = v == WhisperV1
				return t, kindV
			}
		case "TS": // text string
			val, ni2, okv := cborText(data, i)
			if !okv {
				return "", false
			}
			t = string(val)
			i = ni2
			seenT = true
			if seenW && seenT {
				kindV = v == WhisperV1
				return t, kindV
			}
		default:
			// unknown field; skip its value (uint or text)
			if data[i]&0xe0 == 0x60 { // text
				_, ni2, _ := cborText(data, i)
				i = ni2
			} else if data[i]&0xe0 == 0x00 { // uint
				_, ni2, _ := cborUint(data, i)
				i = ni2
			} else {
				break
			}
		}
	}
	return t, kindV && seenW && seenT
}

// cborText reads a CBOR text string (major type 3) starting at data[i].
func cborText(data []byte, i int) ([]byte, int, bool) {
	if i >= len(data) || data[i]&0xe0 != 0x60 {
		return nil, i, false
	}
	ai := data[i] & 0x1f
	i++
	var n int
	switch {
	case ai < 24:
		n = int(ai)
	case ai == 24:
		if i >= len(data) {
			return nil, i, false
		}
		n = int(data[i])
		i++
	case ai == 25:
		if i+2 > len(data) {
			return nil, i, false
		}
		n = int(data[i])<<8 | int(data[i+1])
		i += 2
	case ai == 26:
		if i+4 > len(data) {
			return nil, i, false
		}
		n = int(data[i])<<24 | int(data[i+1])<<16 | int(data[i+2])<<8 | int(data[i+3])
		i += 4
	default:
		return nil, i, false
	}
	if i+n > len(data) {
		return nil, i, false
	}
	return data[i : i+n], i + n, true
}

// cborUint reads a CBOR unsigned integer (major type 0).
func cborUint(data []byte, i int) (uint64, int, bool) {
	if i >= len(data) || data[i]&0xe0 != 0x00 {
		return 0, i, false
	}
	ai := data[i] & 0x1f
	i++
	var v uint64
	switch {
	case ai < 24:
		v = uint64(ai)
	case ai == 24:
		if i >= len(data) {
			return 0, i, false
		}
		v = uint64(data[i])
		i++
	case ai == 25:
		if i+2 > len(data) {
			return 0, i, false
		}
		v = uint64(data[i])<<8 | uint64(data[i+1])
		i += 2
	case ai == 26:
		if i+4 > len(data) {
			return 0, i, false
		}
		v = uint64(data[i])<<24 | uint64(data[i+1])<<16 | uint64(data[i+2])<<8 | uint64(data[i+3])
		i += 4
	case ai == 27:
		if i+8 > len(data) {
			return 0, i, false
		}
		for b := 0; b < 8; b++ {
			v = v<<8 | uint64(data[i+b])
		}
		i += 8
	default:
		return 0, i, false
	}
	return v, i, true
}

// ParsePointerFromData attempts pointer decode from raw bytes. Pointer
// whispers carry K/C as CBOR byte-strings (major type 2); decoding them from
// the raw padded payload is a rarer path — return not-ok so callers fall back
// to the payload_rpc parse. (Text whispers are the common Engram case and are
// handled by ParseArgsFromData.)
func ParsePointerFromData(data []byte) ([32]byte, [32]byte, bool) {
	return [32]byte{}, [32]byte{}, false
}

// BuildArgs renders a whisper into the payload Arguments for a transfer.
func BuildArgs(text string) (anchor.Arguments, error) {
	if len(text) > MaxTextLen {
		return nil, fmt.Errorf("%w: %d > %d", ErrTooLong, len(text), MaxTextLen)
	}
	return anchor.Arguments{
		{Name: ArgW, DataType: anchor.DataUint64, Value: WhisperV1},
		{Name: ArgT, DataType: anchor.DataString, Value: text},
	}, nil
}

// BuildPointerArgs renders a pointer-whisper: K=ephemeral pub, C=body CID,
// no text. Used when a long body is held by the sender and fetched by CID.
func BuildPointerArgs(ephPub, bodyCID [32]byte) anchor.Arguments {
	return anchor.Arguments{
		{Name: ArgW, DataType: anchor.DataUint64, Value: PointerV1},
		{Name: "K", DataType: anchor.DataHash, Value: hex.EncodeToString(ephPub[:])},
		{Name: "C", DataType: anchor.DataHash, Value: hex.EncodeToString(bodyCID[:])},
	}
}

// ParseArgs reads a whisper out of payload_rpc. Returns ok=false if the args
// are not a whisper (different marker), so callers skip non-whisper transfers.
func ParseArgs(args anchor.Arguments) (text string, ok bool) {
	var kindV, seenW, seenT bool
	var v uint64
	var t string
	for _, a := range args {
		switch a.Name + a.DataType {
		case ArgW + anchor.DataUint64:
			if x, err := uintVal(a.Value); err == nil {
				v = x
				seenW = true
			}
		case ArgT + anchor.DataString:
			if s, err := strVal(a.Value); err == nil {
				t = s
				seenT = true
			}
		}
	}
	kindV = seenW && v == WhisperV1
	return t, kindV && seenT
}

// ParsePointer reads a pointer-whisper (K + C). ok=false if not a pointer form.
func ParsePointer(args anchor.Arguments) (ephPub, bodyCID [32]byte, ok bool) {
	var seenW, seenK, seenC bool
	var v uint64
	for _, a := range args {
		switch a.Name + a.DataType {
		case ArgW + anchor.DataUint64:
			if x, err := uintVal(a.Value); err == nil {
				v = x
				seenW = true
			}
		case "K" + anchor.DataHash:
			if h, err := hashVal(a.Value); err == nil {
				ephPub = h
				seenK = true
			}
		case "C" + anchor.DataHash:
			if h, err := hashVal(a.Value); err == nil {
				bodyCID = h
				seenC = true
			}
		}
	}
	return ephPub, bodyCID, seenW && v == PointerV1 && seenK && seenC
}

func hashVal(v interface{}) ([32]byte, error) {
	var h [32]byte
	switch x := v.(type) {
	case string:
		b, err := hex.DecodeString(x)
		if err != nil || len(b) != 32 {
			return h, fmt.Errorf("bad hash hex")
		}
		copy(h[:], b)
	case []byte:
		if len(x) != 32 {
			return h, fmt.Errorf("bad hash bytes")
		}
		copy(h[:], x)
	case [32]byte:
		return x, nil
	default:
		return h, fmt.Errorf("unhandled hash type %T", v)
	}
	return h, nil
}

// Send posts a whisper (a real min-postage transfer whose payload is the line)
// to recipientAddr. Returns the txid. The line is confidential end-to-end by
// DERO's own point-to-point payload encryption.
func Send(ctx context.Context, client *dero.Client, recipientAddr, text string) (string, error) {
	args, err := BuildArgs(text)
	if err != nil {
		return "", err
	}
	// Historical native sends are compatibility-only, but when this low-level
	// helper is used Spore still avoids the ring-2 default.
	return client.PostPayload(ctx, recipientAddr, args, dero.DefaultSporeRingSize)
}

// Codec renders/parses spore payloads into a chain.Chain's native form.
// whisper talks to a chain only through Codec + chain.Chain, so the core has
// no dependency on any specific chain backend.
type Codec interface {
	// EncodeText renders a short-line whisper (kind=text) to a chain.Payload.
	EncodeText(text string) (chain.Payload, error)
	// EncodePointer renders a long-body pointer whisper to a chain.Payload.
	EncodePointer(ephPub, bodyCID [32]byte) (chain.Payload, error)
	// DecodeText parses a received payload; ok=false if not a text whisper.
	DecodeText(p chain.Payload) (text string, ok bool)
	// DecodePointer parses a received payload; ok=false if not a pointer.
	DecodePointer(p chain.Payload) (ephPub, bodyCID [32]byte, ok bool)
}

// DeroCodec implements Codec over the dero backend's payload envelope.
type DeroCodec struct{}

// EncodeText implements Codec.
func (DeroCodec) EncodeText(text string) (chain.Payload, error) {
	args, err := BuildArgs(text)
	if err != nil {
		return nil, err
	}
	return dero.ArgsToPayload(args)
}

// EncodePointer implements Codec.
func (DeroCodec) EncodePointer(ephPub, bodyCID [32]byte) (chain.Payload, error) {
	return dero.ArgsToPayload(BuildPointerArgs(ephPub, bodyCID))
}

// DecodeText implements Codec.
func (DeroCodec) DecodeText(p chain.Payload) (string, bool) {
	args, err := dero.PayloadToArgs(p)
	if err != nil {
		return "", false
	}
	return ParseArgs(args)
}

// DecodePointer implements Codec.
func (DeroCodec) DecodePointer(p chain.Payload) ([32]byte, [32]byte, bool) {
	args, err := dero.PayloadToArgs(p)
	if err != nil {
		return [32]byte{}, [32]byte{}, false
	}
	return ParsePointer(args)
}

// SendChain posts a whisper through any chain.Chain backend.
func SendChain(ctx context.Context, c chain.Chain, codec Codec, recipientAddr, text string) (string, error) {
	p, err := codec.EncodeText(text)
	if err != nil {
		return "", err
	}
	res, err := c.PostPayload(ctx, recipientAddr, p, 1)
	if err != nil {
		return "", err
	}
	return res.TxID, nil
}

// SendLongChain posts a long-body pointer whisper through any chain.Chain.
func SendLongChain(ctx context.Context, c chain.Chain, codec Codec, recipientAddr string, ephPub, bodyCID [32]byte) (string, error) {
	p, err := codec.EncodePointer(ephPub, bodyCID)
	if err != nil {
		return "", err
	}
	res, err := c.PostPayload(ctx, recipientAddr, p, 1)
	if err != nil {
		return "", err
	}
	return res.TxID, nil
}

// SenderSignedCodec is implemented by a codec that can name WHO signed a payload.
//
// Codec exposes only DecodeText/DecodePointer, so a receiver built on that
// interface alone can report only inc.Sender -- a chain-supplied string that no
// signature vouches for -- and would be presenting a label as an identity.
// internal/secure.Codec implements this interface, and its unwrapSender has
// ALREADY verified the signature (and refused unpinned senders when any key is
// pinned) before returning the key, so a value obtained here is authenticated
// rather than asserted.
//
// A codec that does not implement it is not an error: the message is still
// delivered and SenderSigPub stays empty, so a reader can tell an attributed
// message from an unattributed one. Downgrading silently would be the defect;
// saying so in the record is the fix.
type SenderSignedCodec interface {
	DecodeTextSender(p chain.Payload) (text string, senderSigPub []byte, ok bool)
	DecodePointerSender(p chain.Payload) (ephPub, bodyCID [32]byte, senderSigPub []byte, ok bool)
}

// EnvelopeAwareCodec is implemented by a codec that can say whether a payload
// arrived inside an envelope AT ALL.
//
// WHY THIS IS NOT SenderSignedCodec. Those two questions look alike and are not:
// SenderSignedCodec answers "which key signed this", which is only meaningful
// once something was signed. This answers "was there ever a container that could
// carry a signature" -- and on DERO the answer is structurally NO for the
// chain's own whisper format, because the wallet encrypts the payload to the
// recipient itself. There is no envelope, no signer, and no pin can cover it.
//
// MEASURED 2026-12-14 through Mailbox.Deliver with the codec the shipped
// `mailbox run -chain dero` builds (NewRecvCodecLegacy), over a native whisper:
//
//	{"kind":"text","txid":"native-tx","sender":"dero-sender-xyz",
//	 "received_at":1796312540,"size":19,"text":"native dero whisper"}
//
// Not one field said the payload carried no envelope. The only trace was the
// ABSENCE of sender_sig_pub -- the identical absence an injected unsigned
// payload leaves -- so the record could not separate bar 1's "this chain cannot
// authenticate this shape of mail" from "someone posted unattributable mail".
// Those have opposite remedies: accept-and-explain versus distrust-the-sender.
//
// A codec that does not implement it is not an error: the record then says
// nothing about envelope-ness, which is honest for a record written before this
// field existed. Inventing a value there would be the defect, not the fix.
type EnvelopeAwareCodec interface {
	PayloadIsEnvelope(p chain.Payload) bool
}

// decodeTextSigned uses the sender-aware decode when the codec offers it, so the
// verified signer is carried instead of discarded.
func decodeTextSigned(codec Codec, p chain.Payload) (string, []byte, bool) {
	if s, ok := codec.(SenderSignedCodec); ok {
		return s.DecodeTextSender(p)
	}
	text, ok := codec.DecodeText(p)
	return text, nil, ok
}

// decodePointerSigned mirrors decodeTextSigned for pointer-whispers.
func decodePointerSigned(codec Codec, p chain.Payload) (ephPub, bodyCID [32]byte, sigPub []byte, ok bool) {
	if s, ok := codec.(SenderSignedCodec); ok {
		return s.DecodePointerSender(p)
	}
	eph, cid, ok := codec.DecodePointer(p)
	return eph, cid, nil, ok
}

// RecvChain polls any chain.Chain for incoming whispers/pointers, decoding with
// codec, and delivers each exactly once.
func RecvChain(ctx context.Context, c chain.Chain, codec Codec, opts chain.WatchOpts) (<-chan Msg, <-chan error) {
	ch, errc, _ := RecvChainObservingRefusals(ctx, c, codec, opts, nil)
	return ch, errc
}

// RecvChainObservingRefusals is RecvChain plus a receiver for payloads the codec
// REFUSED, with the cause named.
//
// WHY THIS EXISTS. internal/whisper/refusal.go calls RefusalUnpinned "the one
// cause that must never be silent", and internal/secure/codec.go repeats it at
// the refusal site: "this is the one refusal that must never be silent".
// MEASURED 2026-12-09 at 61042ed, both statements were false of every receive
// path built on this function. RecvChain called decodeTextSigned /
// decodePointerSigned and did nothing with `ok == false` but skip the payload,
// and the Codec interface it is built on exposes only DecodeText /
// DecodePointer, neither of which carries a cause. So from inside RecvChain a
// payload refused BY THE PIN and a payload that was never ours were the same
// event: both simply absent from the output channel.
//
// The consequences differed by path. `mailbox list` counts refusals durably in
// refusals.json, so an operator there can see sender_not_pinned. `msg recv` --
// the receive path docs/SENDER_AUTH.md documents for evm|xmr|solana -- ranged
// over this channel and printed delivered messages only: measured, the whole
// msgRecv body contained zero occurrences of "refus". A user who ran
// `spore msg recv -pin <alice>` and got mail from Mallory therefore saw NOTHING:
// no error, no count, no line. Enforcement was working and the operator could
// not tell it from an empty inbox, which is precisely the collapse refusal.go
// was written to prevent.
//
// THE OBSERVER IS OPTIONAL AND FIRES ON REFUSALS ONLY. A nil observer keeps the
// old behaviour exactly, so every existing caller is unchanged. It is called
// only when both decoders declined AND the codec implements RefusalExplainer,
// so a plain Codec that cannot explain itself reports nothing rather than
// reporting RefusalUnreported for every non-whisper payload on the chain.
func RecvChainObservingRefusals(ctx context.Context, c chain.Chain, codec Codec, opts chain.WatchOpts, refused func(RefusalCause)) (<-chan Msg, <-chan error, <-chan RefusalCause) {
	ch := make(chan Msg)
	errc := make(chan error, 1)
	// Buffered and one-way: the goroutine below must never block on a caller that
	// stopped reading refusals, or a quiet receiver would stall delivery.
	rc := make(chan RefusalCause, 16)
	explainer, canExplain := codec.(RefusalExplainer)
	go func() {
		defer close(ch)
		defer close(errc)
		defer close(rc)
		notify := func(p chain.Payload) {
			if !canExplain {
				return
			}
			cause := explainer.TextRefusalCause(p)
			// RefusalNone means the payload DOES decode, so reporting it here would
			// trade silence for a lie. A pointer payload that decodes can also reach
			// here (the text decoder declined it), which is why this check is on the
			// cause and not on the decoders' results alone.
			if cause == RefusalNone {
				return
			}
			select {
			case rc <- cause:
			default:
				// A full buffer means nobody is reading. Dropping here loses a report;
				// blocking would stall the receive loop. Delivery wins.
			}
			if refused != nil {
				refused(cause)
			}
		}
		in, werr := chain.Watch(ctx, c, opts)
		for {
			select {
			case inc, ok := <-in:
				if !ok {
					return
				}
				if text, sigPub, isText := decodeTextSigned(codec, inc.Payload); isText {
					select {
					case ch <- Msg{TXID: inc.TxID, TopoHeight: inc.TopoHeight, Sender: inc.Sender, SenderSigPub: sigPub, Text: text}:
					case <-ctx.Done():
						return
					}
					continue
				}
				if eph, cid, sigPub, isPtr := decodePointerSigned(codec, inc.Payload); isPtr {
					select {
					case ch <- Msg{TXID: inc.TxID, TopoHeight: inc.TopoHeight, Sender: inc.Sender, SenderSigPub: sigPub, HasPointer: true, EphPub: eph, BodyCID: cid}:
					case <-ctx.Done():
						return
					}
					continue
				}
				// Neither decoder accepted it. That is a refusal, and now it is said.
				notify(inc.Payload)
			case err, ok := <-werr:
				if !ok {
					return
				}
				select {
				case errc <- err:
				case <-ctx.Done():
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch, errc, rc
}

// Recv polls get_transfers (in:true) for incoming whispers and delivers each as
// it confirms. Delivered entry identities are deduped so a whisper fires once.
// Non-whisper incoming transfers are skipped.
//
// statePath optionally names a file that persists the scan cursor and the
// delivered-identity set across restarts, so a restart resumes where the
// previous run stopped instead of re-delivering the wallet's entire history.
// An empty statePath keeps the historical in-memory-only behavior.
func Recv(ctx context.Context, client *dero.Client, minHeight uint64, interval time.Duration, statePath string) (<-chan Msg, <-chan error) {
	ch := make(chan Msg)
	errc := make(chan error, 1)
	go func() {
		defer close(ch)
		defer close(errc)
		state, err := LoadRecvState(statePath)
		if err != nil {
			errc <- err
			return
		}
		cursor := minHeight
		seen := map[string]bool{}
		if state != nil {
			if state.Cursor > cursor {
				cursor = state.Cursor
			}
			seen = state.seenSet()
		}
		for {
			entries, err := client.GetTransfers(ctx, dero.GetTransfersParams{In: true, MinHeight: cursor})
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				errc <- err
				return
			}
			// batchMax commits only after the whole batch has been delivered or
			// deliberately skipped. Advancing the cursor per-entry before the
			// delivery attempt (as the old code did) could leave an undelivered
			// message behind when ctx is cancelled mid-batch: the cursor would
			// already point past it and a restart would never re-poll it.
			// DERO R153 get_transfers min_height is a block-height filter;
			// topoheight is a different DAG coordinate and must not drive it.
			batchMax := cursor
			for _, e := range entries {
				if e.TXID == "" {
					continue
				}
				if e.Height > batchMax {
					batchMax = e.Height
				}
				raw, err := dero.EntryPayload(e)
				if err != nil {
					continue // malformed or undecodable payload — skip
				}
				id := dero.EntryIdentity(e, raw)
				if id == "" || seen[id] {
					continue
				}
				args, err := dero.PayloadToArgs(raw)
				if err != nil {
					continue // malformed typed payload — skip
				}
				text, isWhisper := ParseArgs(args)
				if isWhisper {
					select {
					case ch <- Msg{TXID: e.TXID, TopoHeight: e.TopoHeight, Sender: e.Sender, Text: text}:
						seen[id] = true
						if state != nil {
							state.addSeen(id, e.Height)
						}
					case <-ctx.Done():
						return // cursor NOT committed — the batch is re-polled on restart
					}
					continue
				}
				eph, cid, isPtr := ParsePointer(args)
				if isPtr {
					select {
					case ch <- Msg{TXID: e.TXID, TopoHeight: e.TopoHeight, Sender: e.Sender,
						HasPointer: true, EphPub: eph, BodyCID: cid}:
						seen[id] = true
						if state != nil {
							state.addSeen(id, e.Height)
						}
					case <-ctx.Done():
						return // cursor NOT committed — the batch is re-polled on restart
					}
					continue
				}
			}
			cursor = batchMax
			if state != nil {
				state.Cursor = cursor
				// BOUND THE STATE FILE. Seen only ever grew before this: the
				// set records a digest per delivered message and nothing could
				// prove an entry dead, so a long-lived mailbox accumulated a
				// digest per message forever while SaveRecvState rewrote the
				// whole file after every batch. MEASURED 2026-12-08: 1,000,000
				// messages marshalled to a 65,429.7 KB state file.
				//
				// The threshold is what keeps this from changing behaviour for
				// ordinary inboxes: below it nothing is pruned and the file is
				// what it always was. Above it, entries strictly below the
				// cursor are dropped -- the cursor has passed those heights and
				// R153 get_transfers filters on MinHeight, so they can never be
				// re-polled and their digests can never be needed again. The
				// boundary height is deliberately NOT pruned: the next poll asks
				// for MinHeight=cursor INCLUSIVE, and that digest is the only
				// thing stopping a re-delivery.
				if len(state.Seen) > recvSeenPruneThreshold {
					state.pruneBelow(cursor)
				}
				if err := SaveRecvState(statePath, state); err != nil {
					errc <- err
					return
				}
			}
			select {
			case <-time.After(interval):
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch, errc
}

// Msg is one delivered whisper.
type Msg struct {
	TXID       string
	TopoHeight int64
	Sender     string
	Text       string // short line (WhisperV1); empty for pointer form
	HasPointer bool
	EphPub     [32]byte // for pointer form: sender ephemeral pub
	BodyCID    [32]byte // for pointer form: body to fetch
	// SenderSigPub is the Ed25519 signing key the envelope was VERIFIED with, or
	// nil when the payload carried no envelope signature.
	//
	// Sender is a chain-supplied string that NO signature vouches for. This field
	// is the difference: it is set only when a codec verified a signature over a
	// transcript binding our own key, so a reader can tell an authenticated
	// message from an unattributed one instead of reading a chain label as an
	// identity.
	SenderSigPub []byte
}

// --- value coercion helpers ---

func uintVal(v interface{}) (uint64, error) {
	switch x := v.(type) {
	case uint64:
		return x, nil
	case int64:
		if x < 0 {
			return 0, errors.New("neg")
		}
		return uint64(x), nil
	case float64:
		if x < 0 || x >= 18446744073709551616.0 || x != float64(uint64(x)) {
			return 0, errors.New("invalid uint64")
		}
		return uint64(x), nil
	case string:
		u, err := strconv.ParseUint(strings.TrimSpace(x), 10, 64)
		if err != nil {
			return 0, err
		}
		return u, nil
	}
	return 0, fmt.Errorf("unhandled uint type %T", v)
}

func strVal(v interface{}) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case []byte:
		return string(x), nil
	}
	return "", fmt.Errorf("unhandled string type %T", v)
}
