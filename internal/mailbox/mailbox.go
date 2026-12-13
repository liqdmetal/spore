// Package mailbox is the always-on, cross-chain RECIPIENT side of mycelium
// long-body delivery. A mailbox:
//
//   - holds the recipient's long-term mycelium X25519 key and a durable
//     DiskStore in one directory (the key is generated on first open and
//     persisted so bodies decrypt across restarts),
//   - accepts HTTP PUSH of ciphertext bodies by CID, so a sender whose node is
//     not publicly reachable can hand the body to the mailbox and then only
//     post the tiny pointer-whisper on-chain,
//   - runs a chain scanner over ANY chain.Chain backend (dero/evm/xmr/solana)
//     that watches for pointer-whispers and, on each one, fetches + verifies +
//     decrypts the referenced body and stores the plaintext durably, and
//   - exposes list/get over HTTP and direct calls so the user can read what
//     arrived while it runs headless.
//
// It is transport-agnostic by design: the body fetch is a pluggable FetchFunc
// (local store, a peer transport, or an in-memory transport in tests), so the
// decrypt-on-pointer-scan core is unit-testable with no live chain or node.
package mailbox

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/longmsg"
	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/store"
	"github.com/liqdmetal/spore/internal/whisper"
)

// keyFile is the name (inside the mailbox dir) of the hex-encoded 32-byte
// long-term X25519 scalar the mailbox decrypts with.
const keyFile = "key"

// msgsFile is the JSON-lines durable plaintext log inside the mailbox dir.
const msgsFile = "messages.log"

// Mailbox is one recipient's durable long-body receiver + body store.
type Mailbox struct {
	dir      string
	prekeyMu sync.RWMutex
	prekey   *ratchet.SPKBundle
	// batch is the queue of single-use PUBLIC prekey bundles (distinct OPKs,
	// pre-signed offline by the owner). GET /prekey pops one per request.
	batch []ratchet.SPKBundle
	st    store.Store // durable ciphertext store (HTTP-pushed + local bodies)
	ep    *longmsg.Endpoint
	log   *MessageLog
	// logTTL bounds how long decrypted messages persist on disk (rot).
	logTTL time.Duration
	// noSenderLog, when set, blanks metadata that identifies WHO sent a message
	// before it is persisted to the durable log. A Model-B hosted mailbox
	// operator (who reads the log) then cannot tell who sent each message — only
	// that one arrived. The recipient on the phone learns the sender from
	// context, not from the service's on-disk record. Default off (local
	// personal mailboxes may want to keep the sender).
	//
	// This covers BOTH identifying fields, not just the chain sender string:
	// SenderSigPub is the Ed25519 public key that signed the envelope, and it is
	// a stable per-identity value. Leaving it in place while blanking the string
	// beside it would keep the linking property the promise exists to remove —
	// the operator could still group all of one person's mail, across every
	// mailbox on the service, and match it anywhere else that key appears.
	// That asymmetry was real: noSenderLog predates SenderSigPub by 80 days
	// (76d14f0 then 2f643aa), so sanitize() was never taught about the field.
	noSenderLog bool
	// deliverySalt is the per-mailbox HMAC salt (see DeliveryKey) used to
	// replace a retained chain txid with an opaque surrogate under noSenderLog.
	deliverySalt []byte

	// prekeyLimiter gates GET /prekey pops per client IP (audit M1). Lazily
	// initialized under prekeyMu so every HTTP handler shares one budget.
	prekeyLimiter *prekeyLimiter

	// refusals counts WHY payloads were dropped, by named cause. It exists
	// because a refusal and a payload that was never ours both returned the
	// same ("", nil, false) and so both left the inbox empty with no record
	// of which had happened -- and those two have opposite remedies.
	refusalMu sync.Mutex
	refusals  map[whisper.RefusalCause]int

	// refusalErr records why the DURABLE refusal record could not be read, so
	// an empty map is never read as "nothing was refused". The counts live in
	// refusals.json because the surface an operator checks ("mailbox list")
	// runs in a different PROCESS from the scanner that records them.
	refusalErr error
}

// CorruptLogLines reports how many undecryptable log lines were skipped on the
// last read/trim (health signal).
//
// TrimReport now carries this with the result, so a caller that has the report
// does not need this accessor: reading a counter AFTER the pass it describes is
// how the undated loss went unreported for a release.
func (m *Mailbox) CorruptLogLines() int { return m.log.CorruptLines() }

// UndatedDropped reports how many messages the last Trim dropped because their
// age could not be proven. It exists so a caller holding only the mailbox can
// ask; a caller holding the TrimReport already has the same number and should
// read it there instead of re-reading state after the fact.
func (m *Mailbox) UndatedDropped() int { return m.log.UndatedDropped() }

// SetNoSenderLog toggles whether the durable log records the sender. Intended
// for a hosted/Model-B mailbox where the operator must not learn who messages
// whom. Safe to call at any time; affects messages persisted after the call.
func (m *Mailbox) SetNoSenderLog(on bool) { m.noSenderLog = on }

// SetLogTTL sets how long decrypted messages stay in the on-disk log before
// TrimLog rewrites them away (default DefaultLogTTL; <= 0 disables trimming).
func (m *Mailbox) SetLogTTL(ttl time.Duration) { m.logTTL = ttl }

// SetReclaimUnreadable controls whether log rotation DESTROYS lines that are
// shaped like sealed records but will not open under the key in force, instead
// of preserving them for ever (see MessageLog.SetReclaimUnreadable). It exists
// on the wrapper because the CLI holds a *Mailbox, not a *MessageLog, and a
// control nobody can reach is the same defect one layer up.
//
// OFF by default and it must stay that way: a rotated log key looks exactly
// like damage, and reclaiming makes those bytes unrecoverable.
//
// REACHED THROUGH reflect ON PURPOSE. This package's pre-fix controls overlay an
// OLD log.go and then run the whole package, which compiles THIS file too. A
// direct call to m.log.SetReclaimUnreadable would break those controls with a
// BUILD failure, and this repository's rule (trimalert_repair_is_announced_test.go)
// is that a build failure is a control which measured nothing. Reflection keeps
// this file compiling against both trees, so the existing controls keep
// measuring their own defects.
func (m *Mailbox) SetReclaimUnreadable(on bool) {
	if m.log == nil {
		return
	}
	if v := reflect.ValueOf(m.log).MethodByName("SetReclaimUnreadable"); v.IsValid() {
		v.Call([]reflect.Value{reflect.ValueOf(on)})
	}
}

// ReclaimsUnreadable reports the policy in force, so a startup line can state
// which one is active rather than leaving the operator to assume the default.
// Absent on a pre-fix log, where the answer is always false.
func (m *Mailbox) ReclaimsUnreadable() bool {
	if m.log == nil {
		return false
	}
	if v := reflect.ValueOf(m.log).MethodByName("ReclaimsUnreadable"); v.IsValid() {
		return v.Call(nil)[0].Bool()
	}
	return false
}

// NotifyOpaque returns the identifier an ARRIVAL NOTIFICATION may carry for
// this delivery: the raw chain txid on a local mailbox, and the SAME HMAC
// surrogate the log stores under noSenderLog.
//
// WHY THIS EXISTS. sanitize() replaces the retained TxID under noSenderLog
// because on EVM and Solana a txid resolves to its sender on any public
// explorer. The notification path was never routed through that decision, so
// the raw txid the log had just withheld was written to
// <usersDir>/outbox/<user>.json — a file in the operator's own tree — and
// handed to the configured provider. MEASURED 2026-12-03 against the real
// notifyBodyPut with a provider that fails (the only state in which an event
// STAYS queued rather than being drained immediately): the outbox held
//
//	{"TxID":"0xdeadbeefcafe1234...","Subject":"Spore private message pending"}
//
// for a mailbox whose own log stores a surrogate, and `mailbox host` defaults
// -privacy to TRUE for exactly the hosted operator this protects against.
//
// It is the SAME predicate, not a second spelling of it: DeliveryKey with the
// same per-mailbox salt, so the notified id equals the stored id and dedupe,
// Get(real txid) and lookup all keep working.
//
// It REFUSES (returns "") rather than falling back to the raw value when a
// surrogate cannot be derived: a privacy promise that silently leaks on its
// error path is not a promise. The caller skips the notification and says so.
func (m *Mailbox) NotifyOpaque(txid string) string {
	txid = strings.TrimSpace(txid)
	if txid == "" {
		return ""
	}
	if !m.noSenderLog {
		return txid
	}
	return DeliveryKey(m.deliverySalt, txid)
}

// TrimLog rewrites the message log, dropping messages older than the log TTL
// (rot, audit H5), re-encrypting any legacy plaintext lines, and dropping
// corrupt lines. It returns what the pass DID -- including what it destroyed --
// rather than only the number kept, so a caller cannot report a successful rot
// while hiding a loss. Call periodically (mailbox run does, on the reap
// cadence).
func (m *Mailbox) TrimLog(now time.Time) (TrimReport, error) {
	return m.log.Trim(now, m.logTTL)
}

// sanitize blanks metadata the mailbox operator should not retain when
// noSenderLog is set. It must cover EVERY field that names the sender — a
// partially sanitized record is worse than an unsanitized one, because the
// caller believes the promise holds.
//
// Sanitizing here does NOT weaken authentication: the codec has already
// verified the signature before the message reaches this point, and a LOCAL
// mailbox (noSenderLog off) keeps both fields. What this removes is the hosted
// operator's ability to RETAIN the signer — not the recipient's ability to see
// it, since the recipient holds their own key and their own log.
func (m *Mailbox) sanitize(msg *Message) {
	if m.noSenderLog {
		// Set BEFORE blanking, so the flag describes what WAS there.
		if msg.SenderSigPub != "" {
			msg.SignerWithheld = true
		}
		msg.Sender = ""
		msg.SenderSigPub = ""
		// TxID NAMES THE SENDER TOO, and blanking the label beside it was not
		// the promise. On EVM and Solana a txid resolves to its sender on any
		// public explorer (tx.From / fee payer), so a log that kept the raw
		// txid gave the hosted operator the identity sanitize() had just
		// removed -- in a field the operator can join against the chain
		// themselves, with no key needed. MEASURED 2026-12-03: a delivery
		// under noSenderLog recorded Sender="" SigPub="" and
		// TxID="0xdeadbeefcafe1234".
		//
		// The txid cannot be DROPPED: it is the delivery key (keyOf), so
		// removing it makes every redelivery append a duplicate. A
		// deterministic surrogate keeps de-duplication and lookup-by-txid
		// working while the stored record holds nothing that resolves to an
		// identity.
		if msg.TxID != "" {
			if surrogate := DeliveryKey(m.deliverySalt, msg.TxID); surrogate != "" {
				msg.TxID = surrogate
				msg.TxIDWithheld = true
			}
		}
	}
}

// Open opens (creating if needed) a mailbox rooted at dir. When priv is nil it
// is loaded from <dir>/key, or a fresh key is generated + persisted. Returns
// the mailbox ready to serve bodies, scan a chain, and read messages.
func Open(dir string, priv []byte) (*Mailbox, error) {
	if dir == "" {
		return nil, errors.New("mailbox: empty dir")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	st, err := store.NewDiskStore(dir)
	if err != nil {
		return nil, err
	}

	keyPath := filepath.Join(dir, keyFile)
	privRaw := priv
	if privRaw == nil {
		if b, rerr := os.ReadFile(keyPath); rerr == nil {
			d, derr := hex.DecodeString(strings.TrimSpace(string(b)))
			if derr != nil || len(d) != 32 {
				return nil, fmt.Errorf("mailbox: corrupt key file %s", keyPath)
			}
			privRaw = d
		}
	}
	if privRaw == nil {
		// First open: mint + persist a fresh long-term key.
		tmp, err := longmsg.NewEndpoint(st)
		if err != nil {
			return nil, err
		}
		privRaw = tmp.PrivKey()
		if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(privRaw)), 0o600); err != nil {
			crypto.Zero(privRaw)
			return nil, err
		}
	}
	if len(privRaw) != 32 {
		return nil, errors.New("mailbox: key must be 32 bytes")
	}
	ep, err := longmsg.NewEndpointFromPriv(st, privRaw)
	// NOTE: KeyPairFromPriv aliases privRaw as the endpoint's live private key,
	// so privRaw must NOT be zeroed here — zeroing it would wipe the key the
	// mailbox decrypts with.
	if err != nil {
		crypto.Zero(privRaw)
		return nil, err
	}
	// The message log is encrypted with a key derived from the mailbox scalar
	// (audit H5: the old plaintext JSONL log defeated the compost model).
	logKey, err := LogKey(privRaw)
	if err != nil {
		return nil, err
	}
	ml, err := OpenLog(filepath.Join(dir, msgsFile), logKey)
	if err != nil {
		return nil, err
	}
	// The delivery-salt derives the opaque txid surrogates used under
	// noSenderLog. Derived here so it exists for every code path that can
	// sanitize, and never persisted: it is a function of the scalar.
	salt, err := DeliverySalt(privRaw)
	if err != nil {
		return nil, err
	}
	prekey, err := loadPrekey(dir)
	if err != nil {
		return nil, err
	}
	batch, err := loadPrekeyBatch(dir)
	if err != nil {
		return nil, err
	}
	m := &Mailbox{dir: dir, st: st, ep: ep, log: ml, logTTL: DefaultLogTTL,
		prekey: prekey, batch: batch, prekeyLimiter: newPrekeyLimiter(),
		deliverySalt: salt}
	// A durable record that exists but cannot be read is NOT an absence of
	// refusals: refusalErr is kept so callers can tell the two apart.
	m.refusalErr = m.loadRefusals()
	return m, nil
}

// Dir returns the mailbox's data directory.
func (m *Mailbox) Dir() string { return m.dir }

// PublicKey is the long-term X25519 public key senders encrypt long bodies to
// (and, on public chains, the key senders wrap pointer-whispers to).
func (m *Mailbox) PublicKey() []byte { return m.ep.PublicKey() }

// Key returns a copy of the 32-byte private scalar the mailbox decrypts with.
func (m *Mailbox) Key() []byte { return m.ep.PrivKey() }

// Store exposes the durable ciphertext store (used to fetch pushed bodies).
func (m *Mailbox) Store() store.Store { return m.st }

// Reap evicts expired bodies from the ciphertext store and returns how many.
func (m *Mailbox) Reap(now time.Time) int { return m.st.Reap(now) }

// PutBody durably stores a pushed ciphertext body under cid, retained until
// deadline. If deadline is zero the body never burns.
func (m *Mailbox) PutBody(cid [32]byte, body []byte, deadline time.Time) error {
	return m.st.Put(cid, body, deadline)
}

// LocalFetch reads a body from the mailbox's own durable store — the bodies
// senders HTTP-push here. Returns store.ErrNotFound / store.ErrExpired.
func (m *Mailbox) LocalFetch(_ context.Context, cid [32]byte) ([]byte, error) {
	return m.st.Get(cid)
}

// Body serves a stored ciphertext body by CID (for remote peer pull). Returns
// store.ErrNotFound / store.ErrExpired when absent / burned.
func (m *Mailbox) Body(cid [32]byte) ([]byte, error) {
	return m.st.Get(cid)
}

// FetchFunc retrieves a body by CID. LocalFetch, a peer transport, or an
// in-memory transport (tests) all satisfy it. It matches rendezvous.FetchFunc
// so existing transports plug straight in.
type FetchFunc func(ctx context.Context, cid [32]byte) ([]byte, error)

// adaptFetch adapts a ctx-aware FetchFunc to longmsg.Endpoint.ReceiveBody's
// bare (cid) fetch closure.
func adaptFetch(ctx context.Context, fetch FetchFunc) func(cid [32]byte) ([]byte, error) {
	if fetch == nil {
		return nil
	}
	return func(cid [32]byte) ([]byte, error) { return fetch(ctx, cid) }
}

// Message is one decrypted thing the mailbox has received: either a short text
// whisper (Kind "text") or a fetched + decrypted long body (Kind "long").
type Message struct {
	Kind   string `json:"kind"` // "text" | "long"
	CID    string `json:"cid,omitempty"`
	TxID   string `json:"txid"`
	Sender string `json:"sender,omitempty"`
	// SenderSigPub is the hex Ed25519 public key that SIGNED this payload, when
	// the codec could name one. Sender above is the chain-supplied transaction
	// sender and no signature vouches for it; this field does. Empty means "no
	// authenticated signer was available", which is a different fact from
	// "signed by nobody" and must never be read as the latter.
	SenderSigPub string `json:"sender_sig_pub,omitempty"`
	// SignerWithheld records that a VERIFIED signer was deliberately not
	// retained (the hosted/noSenderLog policy blanked it). It is a bool
	// precisely because it must never re-identify: it says THAT this mail was
	// signed, not BY WHOM.
	//
	// MEASURED 2026-12-02 at 36feecf, before this field existed: one real signed
	// delivery through Deliver, rendered by the shipped printMessage --
	//   privacy=false  "signed by f932b32a69f77836..."
	//   privacy=true   "unsigned: no signature vouches for the claimed sender"
	// The second sentence is FALSE. sanitize() withheld the signer on purpose;
	// it did not establish that no signature existed. An empty SenderSigPub had
	// two causes and the renderer could express only one, so the privacy path
	// reintroduced the exact identical rendering between "genuinely signed" and
	// "injected" that printMessage's own comment says it exists to prevent --
	// in the direction that ACCUSES the sender. The operator promise is "cannot
	// tell WHO", and "this was signed" is not who.
	SignerWithheld bool `json:"signer_withheld,omitempty"`
	// NoEnvelope records that this payload did not arrive inside an envelope AT
	// ALL, so no signature could ever have vouched for it and no pin could ever
	// have covered it. It is a fact about the CHAIN'S OWN FORMAT, not about the
	// sender's behaviour.
	//
	// WHY IT MUST BE ITS OWN FIELD. Before this existed, a native DERO whisper
	// (the wallet encrypts to the recipient itself, so there is no envelope)
	// stored the same record as an injected unsigned payload: both had an EMPTY
	// SenderSigPub and nothing else. MEASURED 2026-12-14 through Mailbox.Deliver
	// with the codec the shipped `mailbox run -chain dero` builds:
	//
	//	{"kind":"text","txid":"native-tx","sender":"dero-sender-xyz",
	//	 "received_at":1796312540,"size":19,"text":"native dero whisper"}
	//
	// So the renderer said the same sentence for "this chain cannot
	// authenticate this shape of mail" and "someone posted unattributable
	// mail". Those have OPPOSITE remedies -- accept-and-explain versus
	// distrust-the-sender -- and bar 1's open half is exactly the first one.
	//
	// FALSE means "an envelope was present", not "nothing was measured". A
	// record written before this field existed loads as false with
	// EnvelopeUnstated unset, which is why the renderer must key on the pair.
	NoEnvelope bool `json:"no_envelope,omitempty"`
	// TxIDWithheld records that the chain txid was REPLACED by an opaque
	// delivery surrogate because this mailbox does not retain sender-linking
	// metadata. It says THAT the record is de-identified, never what the txid
	// was -- like SignerWithheld, a bool because any richer value would
	// reintroduce the linking property the policy exists to remove.
	TxIDWithheld bool   `json:"txid_withheld,omitempty"`
	TopoHeight   int64  `json:"topo,omitempty"`
	ReceivedAt   int64  `json:"received_at"` // unix seconds
	BurnDeadline int64  `json:"burn_deadline,omitempty"`
	Size         int    `json:"size,omitempty"`
	Text         string `json:"text"`
}

// SenderSignedCodec is the optional half of whisper.Codec that a codec
// implements when it can name WHO signed a payload.
//
// whisper.Codec exposes only DecodeText/DecodePointer, so a mailbox built on
// that interface alone records inc.Sender — a chain-supplied string that no
// signature vouches for — as though it were the sender. internal/secure.Codec
// implements this interface, and its unwrapSender has ALREADY verified the
// signature (and refused unpinned senders when any key is pinned) before
// returning the key, so a value obtained here is authenticated rather than
// asserted.
//
// A codec that does not implement it is not an error: the message is still
// delivered, and SenderSigPub stays empty so a reader can tell an attributed
// message from an unattributed one. Downgrading silently is the defect; saying
// so in the record is the fix.
type SenderSignedCodec interface {
	DecodeTextSender(p chain.Payload) (text string, senderSigPub []byte, ok bool)
	DecodePointerSender(p chain.Payload) (ephPub, bodyCID [32]byte, senderSigPub []byte, ok bool)
}

// decodeText uses the sender-aware decode when the codec offers it, so the
// authenticated signer is captured instead of discarded.
func decodeText(codec whisper.Codec, p chain.Payload) (string, []byte, bool) {
	if signer, ok := codec.(SenderSignedCodec); ok {
		return signer.DecodeTextSender(p)
	}
	text, ok := codec.DecodeText(p)
	return text, nil, ok
}

// CauseDecodingCodec is a codec that can name WHY it refused a payload.
//
// MEASURED before this existed (probe on the tree at ded8ec7): an armed codec
// answered ("", nil, false) for a validly-signed envelope from an UNPINNED
// sender and for a payload addressed to somebody else. Both are refusals, and
// they have OPPOSITE remedies, so a mailbox that cannot tell them apart cannot
// tell an operator "enforcement is working" from "nobody wrote to you".
//
// A codec that does not implement this leaves every refusal RefusalUnreported,
// which stays distinct from a successful decode: downgrading silently is the
// defect, saying so in the record is the fix.
type CauseDecodingCodec interface {
	DecodeTextSenderCause(p chain.Payload) (text string, senderSigPub []byte, cause whisper.RefusalCause)
	DecodePointerSenderCause(p chain.Payload) (ephPub, bodyCID [32]byte, senderSigPub []byte, cause whisper.RefusalCause)
}

// envelopeFacts records whether a payload arrived inside a container that COULD
// carry a signature.
//
// It answers only when a codec is in hand AND that codec implements
// whisper.EnvelopeAwareCodec. Otherwise it says nothing, which is the honest
// reading of a record written before this question could be asked -- inventing
// "no envelope" there would put a fact on the record that nothing measured.
//
// The nil case is real, not defensive: ReceivePointer is handed a pointer by its
// caller rather than decoding a payload off a chain, so there is no payload to
// ask about and its own comment already says no signature can be read.
func envelopeFacts(codec whisper.Codec, p chain.Payload) (noEnvelope bool) {
	if codec == nil {
		return false
	}
	c, ok := codec.(whisper.EnvelopeAwareCodec)
	if !ok {
		return false
	}
	return !c.PayloadIsEnvelope(p)
}

// decodeTextCause decodes a text payload and reports why it refused it.
func decodeTextCause(codec whisper.Codec, p chain.Payload) (text string, sigPub []byte, cause whisper.RefusalCause) {
	if c, ok := codec.(CauseDecodingCodec); ok {
		return c.DecodeTextSenderCause(p)
	}
	text, sigPub, ok := decodeText(codec, p)
	if ok {
		return text, sigPub, whisper.RefusalNone
	}
	// This codec cannot explain itself. NOT RefusalNone -- a refusal whose
	// cause is unknown must never be spelled the same way as a decode.
	return "", nil, whisper.RefusalUnreported
}

// decodePointerCause mirrors decodeTextCause for body pointers.
func decodePointerCause(codec whisper.Codec, p chain.Payload) (ephPub, bodyCID [32]byte, sigPub []byte, cause whisper.RefusalCause) {
	if c, ok := codec.(CauseDecodingCodec); ok {
		return c.DecodePointerSenderCause(p)
	}
	eph, cid, sigPub, ok := decodePointer(codec, p)
	if ok {
		return eph, cid, sigPub, whisper.RefusalNone
	}
	return [32]byte{}, [32]byte{}, nil, whisper.RefusalUnreported
}

// decodePointer mirrors decodeText for pointer-whispers.
func decodePointer(codec whisper.Codec, p chain.Payload) (ephPub, bodyCID [32]byte, sigPub []byte, ok bool) {
	if signer, ok := codec.(SenderSignedCodec); ok {
		return signer.DecodePointerSender(p)
	}
	eph, cid, ok := codec.DecodePointer(p)
	return eph, cid, nil, ok
}

// encodeSigPub renders a verified signer key as hex, or "" when there is none.
//
// Only a 32-byte raw key is accepted. A legacy unsigned envelope yields nil here
// and MUST stay empty rather than being filled with anything derived from the
// payload: an invented signer is worse than an absent one.
func encodeSigPub(pub []byte) string {
	if len(pub) != 32 {
		return ""
	}
	return hex.EncodeToString(pub)
}

// keyOf answers a message's DELIVERY KEY: the one fact that says "this is the
// same message as the one already stored". Deduplication, Has(), and every
// index rebuild key on it, so the choice of key IS the definition of "same".
//
// A LONG BODY IS IDENTIFIED BY ITS CID, NOT BY THE TXID THAT CARRIED THE
// POINTER. A long message arrives in two pieces: the ciphertext body (named by
// the sha256 CID) and a tiny pointer-whisper posted on a chain (named by the
// chain txid). The SAME body can be referenced by more than one pointer -- a
// sender whose first post looked stuck re-posts the pointer, a relay or a
// reorg surfaces it again, and any scanner that sees both sees two txids for
// one body. Preferring the txid therefore made the two deliveries look like
// two different messages.
//
// MEASURED 2026-12-22 at f746703c, driving the real Mailbox over one body and
// one in-memory transport:
//
//	deliver(pointer, "tx-first")  -> 1 message stored,  count 1
//	deliver(pointer, "tx-second") -> 1 message stored,  count 2
//	List()                          two "long" records, same cid, same text,
//	                                txid tx-first and tx-second
//
// So the recipient was handed the same message twice, which is the delivery
// integrity bug roadmap P0-3 names: "the mailbox could hand out the same
// message to the same recipient more than once". The re-post also reached the
// notify callback a second time, because Deliver returned a message.
//
// The CID is the stronger identity for a long body because it is a function of
// the BYTES: two pointers to one body cannot disagree, while two posts of one
// body routinely disagree on txid. A short text whisper has no body and no CID,
// so the chain txid remains the only identity it has and the fallback keeps
// working unchanged.
//
// This does NOT weaken the noSenderLog promise: the surrogate replaces TxID
// because a txid resolves to a sender on a public explorer, and that reasoning
// is about the RETAINED field, not about which field keys the index. The
// record still holds an opaque surrogate rather than the chain txid, and a
// long record now keys on the CID, which never named a sender.
func keyOf(m Message) string {
	if m.CID != "" {
		return m.CID
	}
	return m.TxID
}

// Deliver decodes one incoming on-chain payload with codec and, if it is a
// pointer-whisper, fetches + verifies + decrypts the long body via fetch and
// stores the plaintext durably. It returns the messages stored (empty when the
// payload is not ours). A body that is burned (store- or deadline-expired)
// yields an error and is NOT stored.
//
// Deliver is a THIN WRAPPER over deliverOutcome (see deliver_outcome.go). It
// keeps this exact signature on purpose: every pre-fix overlay control in this
// package compiles against it, and a signature change would make each one die of
// a build error -- a control that dies of a build error has measured nothing.
//
// The empty result below is ambiguous by the OLD contract -- it means either "not
// ours" or "ours, already held" -- and those two have OPPOSITE burn consequences.
// A caller that has to decide whether to compost must use deliverOutcome, which
// names the difference.
func (m *Mailbox) Deliver(ctx context.Context, inc chain.Incoming, codec whisper.Codec, fetch FetchFunc) ([]Message, error) {
	out, err := m.deliverOutcome(ctx, inc, codec, fetch)
	if err != nil {
		return nil, err
	}
	return out.msgs, nil
}

// refusalToRecord picks the ONE cause to count for a payload both decode passes
// refused. RefusalInner means the envelope opened and only the payload inside
// was unrecognised, which is strictly more informative than "could not open
// it", so it wins when the other pass reached it.
func refusalToRecord(textCause, ptrCause whisper.RefusalCause) whisper.RefusalCause {
	if textCause == whisper.RefusalInner && ptrCause != whisper.RefusalInner {
		return ptrCause
	}
	if ptrCause == whisper.RefusalInner && textCause != whisper.RefusalInner {
		return textCause
	}
	return textCause
}

// recordRefusal counts WHY a payload was dropped, so an operator can tell
// "enforcement is working" from "nobody wrote to me".
//
// MEASURED before this existed (probe at ded8ec7): an armed codec answered
// ("", nil, false) for a validly-signed envelope from an UNPINNED sender and
// for a payload addressed to somebody else, so both left the inbox empty with
// no record of which had happened. Those causes have OPPOSITE remedies -- pin
// that signer, versus ignore it -- so they must not collapse into silence.
func (m *Mailbox) recordRefusal(cause whisper.RefusalCause) {
	if cause == whisper.RefusalNone {
		return
	}
	m.refusalMu.Lock()
	if m.refusals == nil {
		m.refusals = map[whisper.RefusalCause]int{}
	}
	m.refusals[cause]++
	counts := make(map[whisper.RefusalCause]int, len(m.refusals))
	for k, v := range m.refusals {
		counts[k] = v
	}
	m.refusalMu.Unlock()

	// Persist so the count survives this process and is readable by
	// "mailbox list", which opens its own Mailbox in another process.
	//
	// A FAILED WRITE is recorded rather than dropped: a count that exists only
	// in memory is exactly the defect this file exists to fix, so a mailbox
	// that cannot persist must say its durable record is unknown instead of
	// reporting the in-memory figure as the durable one.
	if err := m.writeRefusals(counts); err != nil {
		m.refusalMu.Lock()
		m.refusalErr = fmt.Errorf("persist %s: %w", refusalsFile, err)
		m.refusalMu.Unlock()
	}
}

// RefusalCounts reports how many payloads were dropped for each cause over the
// LIFETIME OF THE MAILBOX DIRECTORY -- not since this process opened it.
//
// "Since this mailbox was opened" is what this comment used to say, and it was
// false: the counters are loaded from refusals.json on Open and incremented into
// that file on every drop, so a restart CONTINUES the series rather than starting
// a new one. MEASURED 2026-12-13 on DESKTOP-V52NF2O: one refusal, reopen, one
// more -> {sender_not_pinned: 2}, and refusals.json holds {"sender_not_pinned":2}.
//
// The distinction is not pedantry. The HTTP surface republishes this figure on
// every response, so a client that reads it as "dropped since my last poll" acts
// on a number that has not moved. stateRefusals states the basis on the wire
// (X-Spore-Refusals-Basis) so the two surfaces cannot disagree about the period.
//
// It includes any cause the caller has never seen before.
//
// It returns a COPY so a reader cannot mutate the counters, and an empty map
// (not nil) when nothing was refused, so "no refusals" is decidable rather than
// an absent field.
func (m *Mailbox) RefusalCounts() map[whisper.RefusalCause]int {
	m.refusalMu.Lock()
	defer m.refusalMu.Unlock()
	out := make(map[whisper.RefusalCause]int, len(m.refusals))
	for k, v := range m.refusals {
		out[k] = v
	}
	return out
}

// ReceivePointer decrypts + stores a long body referenced by an explicit
// pointer (used when a chain carries the full pointer incl. burn deadline, or
// by tests). A pointer past its BurnDeadline is refused before any fetch.
func (m *Mailbox) ReceivePointer(ctx context.Context, ptr *longmsg.Pointer, txid, sender string, topo int64, fetch FetchFunc) (*Message, error) {
	inc := chain.Incoming{TxID: txid, Sender: sender, TopoHeight: topo}
	// nil sigPub: this entry point is handed a pointer by the caller rather
	// than decoding a signed payload off a chain, so there is no signature to
	// read and the record correctly says so instead of inventing one.
	msgs, err := m.receiveLong(ctx, inc, ptr, nil, fetch, nil)
	if err != nil {
		return nil, err
	}
	if len(msgs) == 0 {
		return nil, nil
	}
	return &msgs[0], nil
}

func (m *Mailbox) receiveLong(ctx context.Context, inc chain.Incoming, ptr *longmsg.Pointer, sigPub []byte, fetch FetchFunc, codec whisper.Codec) ([]Message, error) {
	cid := hex.EncodeToString(ptr.CID[:])
	if m.log.Has(keyOf(Message{CID: cid})) {
		return nil, nil // already delivered this body
	}
	// longmsg.ReceiveBody enforces ptr.BurnDeadline (burned -> error) and the
	// CID == sha256(body) integrity gate before decryption.
	plain, err := m.ep.ReceiveBody(ptr, adaptFetch(ctx, fetch))
	if err != nil {
		return nil, err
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
		return nil, err
	}
	return []Message{msg}, nil
}

// List returns all stored (decrypted) messages, newest first.
func (m *Mailbox) List() ([]Message, error) {
	all, err := m.log.All()
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	if all == nil {
		all = []Message{}
	}
	return all, nil
}

// Count reports how many messages the mailbox has stored.
func (m *Mailbox) Count() (int, error) {
	return m.log.Count()
}

// Get looks a message up by CID hex or txid.
func (m *Mailbox) Get(id string) (*Message, error) {
	all, err := m.log.All()
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	for _, msg := range all {
		if msg.TxID == id || msg.CID == id {
			return &msg, nil
		}
	}
	// Under noSenderLog the stored TxID is a surrogate, so a caller holding the
	// REAL txid (the one they read off the chain) would otherwise never find
	// their own message. Deriving the same surrogate makes lookup-by-txid keep
	// working without the log holding the txid.
	if surrogate := DeliveryKey(m.deliverySalt, id); surrogate != "" && surrogate != id {
		for _, msg := range all {
			if msg.TxID == surrogate {
				return &msg, nil
			}
		}
	}
	return nil, store.ErrNotFound
}

// RunScanner polls the chain for incoming whispers/pointers and delivers each
// (fetching + decrypting long bodies via fetch). on, when non-nil, is invoked
// for every message stored so a headless `mailbox run` can report arrivals. It
// returns when ctx is done; transient chain/delivery errors are logged through
// errc and the loop continues.
//
// AutoBurn IS APPLIED PER DELIVERY HERE, NOT BY chain.Watch.
//
// `opts.AutoBurn` asks for compost: erase the on-chain copy once the recipient
// has the message. `chain.Watch` implements that by burning the instant it
// EMITS a payload -- which is correct for a caller that has already got the
// message, and wrong for this one, because emission here is followed by an
// asynchronous fetch that can FAIL. `ScanHub` has burned only after acceptance
// since it was written ("Only an ACCEPTING subscriber may burn"); this path
// handed the flag straight through and inherited the emitter's timing.
//
// MEASURED 2026-12-22 at 90c53d96 on DESKTOP-V52NF2O by driving the real
// RunScanner with AutoBurn armed over one pointer payload carrying BurnKey
// "slot-7" and a fetch returning a transient 503, the exact miss the E2 retry
// queue exists for:
//
//	burns=[slot-7]  stored=0  delivered=0
//
// The on-chain slot was erased and no message was ever stored, so the sender's
// copy was gone and the recipient's did not yet exist -- the delivery was
// destroyed by the act of receiving it, which is the opposite of compost. The
// fetch failing is not exotic: the body store is a remote node, and a body
// fetched after its pointer is burned is unrecoverable if the pointer carried
// the only address.
//
// So the flag is stripped before the watcher sees it and re-applied below, once
// Deliver has returned at least one stored message. An empty result ("not our
// payload") burns nothing, and a failed fetch now leaves the slot INTACT so the
// next poll retries -- the same best-effort contract as chain.Watch, moved to
// the point where it becomes true.
func (m *Mailbox) RunScanner(ctx context.Context, c chain.Chain, codec whisper.Codec, opts chain.WatchOpts, fetch FetchFunc, on func(Message), errc chan<- error) {
	// The watcher must never burn on our behalf; see the doc comment.
	wantBurn := opts.AutoBurn
	opts.AutoBurn = false
	in, werr := chain.Watch(ctx, c, opts)
	burner, canBurn := c.(chain.Burner)
	for {
		select {
		case inc, ok := <-in:
			if !ok {
				return
			}
			out, err := m.deliverOutcome(ctx, inc, codec, fetch)
			if err != nil {
				select {
				case errc <- fmt.Errorf("mailbox: deliver tx %s: %w", inc.TxID, err):
				case <-ctx.Done():
					return
				}
				continue
			}
			for _, msg := range out.msgs {
				if on != nil {
					on(msg)
				}
			}
			// COMPOST ONLY WHAT WAS ACTUALLY DELIVERED. A payload that is not
			// ours (no messages) is not consumed by us, and a burn there would
			// erase another mailbox's mail.
			// COMPOST ON ACCEPTED, NOT ON "STORED A NEW ROW". Two opposite
			// outcomes both returned no messages and only one may burn: "not
			// ours" (the slot belongs to whoever CAN read it) and "ours,
			// already held" (the body is durably here, so the chain copy is
			// exactly the scrap P0-5 is about). MEASURED 2026-12-22 at
			// 59eebef5: one body referenced by two pointers gave
			// stored=1 burns=[slot-first] and left slot-second on chain for
			// ever. A failed fetch is still NOT accepted, so the f4835f4 fix
			// (slot survives a transient 503) is untouched.
			if wantBurn && out.accepted && inc.BurnKey != "" && canBurn {
				// Best-effort: a failed burn never re-delivers or blocks, it
				// just means chain state did not rot on schedule.
				if berr := burner.Burn(ctx, inc.BurnKey); berr != nil {
					select {
					case errc <- fmt.Errorf("mailbox: burn %s: %v", inc.TxID, berr):
					case <-ctx.Done():
						return
					}
				}
			}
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
}
