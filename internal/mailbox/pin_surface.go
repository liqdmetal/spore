package mailbox

import (
	"context"
	"net/http"
	"strconv"
)

// WHETHER THIS MAILBOX POLICES SENDERS AT ALL LIVES HERE, IN ITS OWN FILE, FOR
// THE REASON THE ATTRIBUTION COUNTERS DO (attribution_surface.go): the overlay
// controls in this package compile the WHOLE package against files reverted to
// pinned pre-fix blobs, and a symbol declared in a reverted file is absent from
// the tree such a control builds, so the control dies of `undefined:` -- a build
// error, which measures nothing.
//
// THIS FILE DEPENDS ON NOTHING in http.go, log.go, mailbox.go, scanhub.go or
// retention.go. It reads a context, an http.Request, an http.ResponseWriter and
// the standard library -- not even a Message. Every fact below is about the
// SERVER'S CONFIGURATION, not about a record in the log, which is why it can be
// stated on a request whose body holds no records.
//
// THE DEFECT THIS REMOVES. Bar 2 of ROADMAP-PRODUCTION.md -- "You can prove a
// message came from the person you think it did" -- ends with a residual it
// states in words: "sender pinning ships UNARMED by default, so authenticity is
// attribution only until `-pin` is used". The CLI says exactly that, twice:
// armPins logs "sender pinning ARMED -- N key(s); mail signed by any other key
// will not decode", and the unpinned default announces itself ("NOT ARMED")
// rather than staying silent, which was its own fixed defect
// (cmd/spore/unpinned_sender_auth_is_announced_test.go).
//
// MEASURED 2026-12-23 at HEAD 6a206c1, before this change: grep for Pinned /
// PinnedKeyCount / pin across every non-test .go file in internal/mailbox
// returns ZERO hits. So a process started with no -pin and a process holding an
// armed allowlist of eight contacts served BYTE-IDENTICAL responses on /list and
// /get over the same inbox. The two states mean opposite things about every
// record in that body -- under a pin, an unpinned signer's mail was REFUSED
// before it became a record, so the signers present have been vetted and "from
// X" is an authentication; unarmed, the same field is merely the key the
// envelope claimed -- and a hosted client had no way to tell its operator which
// one it was reading.
//
// WHY THE COUNT ARRIVES IN THE REQUEST CONTEXT AND NOT AS A FIELD ON Mailbox.
//
// The pin list lives in secure.Codec, which this package cannot and should not
// reach: the codec is built by cmd/spore and handed in per delivery, and a
// Mailbox that knew about enforcement would be a second place it can go stale.
// A field on Mailbox is also impossible for the mechanical reason that resolves
// most questions here: the struct is declared in mailbox.go, which controls in
// this package revert, so a field there is absent from the tree such a control
// builds and every non-overlaid file that touched it would fail to compile.
//
// A CONTEXT, NOT AN OUTER http.Handler WRAPPER, for a reason that is a leak and
// not a style preference. cmd/spore wraps the finished handler, and the token
// gate is INSIDE that handler: a wrapper that set this header itself would set
// it on the 401 the gate writes, so an unauthenticated prober could learn how
// many contacts the operator has pinned. The neighbouring headers do not have
// that shape -- they are written inside handleList/handleGet, i.e. after the
// gate -- and a count of the operator's contact list is exactly the
// who-talks-to-whom metadata a hosted mailbox promises not to expose. Carrying
// the count on the request and writing the header where the other read-surface
// headers are written puts this one on the correct side of the gate.

// pinnedSendersContextKey is unexported and of an unexported type, so no other
// package can collide with it or forge it: only WithPinnedSenders sets it.
type pinnedSendersContextKey struct{}

// pinnedSendersHeader carries the SIZE OF THE ACCEPT LIST this mailbox enforces
// senders against -- the number of DISTINCT pinned keys, which is what
// secure.Codec.PinnedKeyCount reports and what armPins already publishes on the
// CLI.
//
// THREE STATES, and the third is the one this header exists for:
//
//	header ABSENT          this surface does not report its pin state (an older
//	                       build, or a path that was never told one)
//	X-Spore-Sender-Pinning: 0
//	                       sender pinning is NOT ARMED. Any validly-signed
//	                       envelope is accepted whatever key signed it, so every
//	                       signer in the body is an ATTRIBUTION and not an
//	                       authentication. This is the documented default.
//	X-Spore-Sender-Pinning: 3
//	                       three distinct keys are pinned; an envelope signed by
//	                       any other key was REFUSED before it became a record.
//
// "0" IS STATED AND NOT OMITTED, WHICH IS THE OPPOSITE OF THE NEIGHBOURING
// COUNTERS, and the difference is real rather than an inconsistency. A record
// count of zero is nothing to report; the ABSENCE of a pin list is the single
// most important thing this surface can say, because it is the default state and
// it silently down-grades every "from X" the client renders. Leaving it absent
// would collapse "unarmed" into "does not report" -- the one-counter-two-
// populations collapse this package keeps closing, here between a state the
// product chose and a state a build cannot express.
//
// THE RESIDUAL A COUNT CANNOT STATE IS ALREADY ON THIS SURFACE. A pin cannot
// cover a DERO-native whisper, which carries no envelope and so no signer
// (ROADMAP-PRODUCTION.md bar 2, and the CLI's own DERO note). That is a fact
// about RECORDS, not about configuration, and /list already publishes it as
// X-Spore-Signer-NoEnvelope. Restating it here would give one fact two spellings
// that can drift.
const pinnedSendersHeader = "X-Spore-Sender-Pinning"

// pinnedSendersUnknown is the value WithPinnedSenders is given by a caller whose
// codec cannot state an accept list. It is deliberately not 0: "this path does
// not report" and "nothing is pinned" are different states, and publishing 0 for
// a codec that enforces nothing at all would answer a question it was never
// asked.
const pinnedSendersUnknown = -1

// PinnedCounter is the optional half of a codec that can state the size of its
// own accept list. Declared as an interface here rather than imported from
// internal/secure for the reason SenderSignedCodec and CauseDecodingCodec are
// declared there: this package is handed a whisper.Codec and must not depend on
// which implementation it is.
type PinnedCounter interface {
	PinnedKeyCount() int
}

// PinnedSendersOf reports the size of c's accept list, or pinnedSendersUnknown
// when c cannot state one.
//
// THE CODEC IS ASKED, NEVER THE ARGUMENTS, which is the lesson armPins already
// carries: Pin() writes into a map keyed by canonical hex, so an operator who
// pinned one contact twice (hex once, raw 32 bytes once) holds an accept list of
// ONE while their flag list has two entries. A whisper.CanonicalCodec holds no
// pin list at all because it enforces nothing, and it must not be reported as
// the documented unarmed default.
func PinnedSendersOf(c interface{}) int {
	if p, ok := c.(PinnedCounter); ok {
		return p.PinnedKeyCount()
	}
	return pinnedSendersUnknown
}

// WithPinnedSenders returns a context carrying the accept-list size a handler
// serving this request should state.
//
// pinned is the count, or pinnedSendersUnknown (or any negative) for "cannot
// report", in which case no header is written and every response is exactly what
// it was before this change.
func WithPinnedSenders(ctx context.Context, pinned int) context.Context {
	return context.WithValue(ctx, pinnedSendersContextKey{}, pinned)
}

// pinnedSendersInContext reports the count a handler should state, and whether
// one was supplied at all.
func pinnedSendersInContext(ctx context.Context) (int, bool) {
	n, ok := ctx.Value(pinnedSendersContextKey{}).(int)
	if !ok || n < 0 {
		return 0, false
	}
	return n, true
}

// stateSenderPinning writes the accept-list size beside the records it governs.
//
// Called from handleList and handleGet -- the two surfaces a client evaluates
// "this came from whom" on -- and from nowhere else, for the reason the refusal
// header is stated there and not on /put: a pin count on a stored BODY describes
// nothing that response says, and a client pulling bytes should not have to skip
// a field about the operator's contact list to reach them.
//
// It writes BEFORE the body, like every neighbour: a header set after the status
// line is dropped.
func stateSenderPinning(w http.ResponseWriter, r *http.Request) {
	n, ok := pinnedSendersInContext(r.Context())
	if !ok {
		return
	}
	w.Header().Set(pinnedSendersHeader, strconv.Itoa(n))
}
