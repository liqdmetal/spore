package mailbox

import (
	"net/http"
	"strconv"
)

// THE FOURTH ATTRIBUTION COUNTER LIVES HERE, IN ITS OWN FILE, FOR THE REASON THE
// FIRST THREE LIVE IN attribution_surface.go: an overlay control must be able to
// revert the handler-side call and get a VERDICT rather than a build error.
//
// The three counters and stateAttribution stay where they are, and their own
// file comment explains why they are not in http.go. This file goes one step
// further: `stateAttribution` is itself the thing an overlay reverts (see
// http_native_whisper_is_not_an_injection_test.go, which rebuilds this package
// against the pre-fix attribution_surface.go blob and re-runs the guard by
// name). A symbol declared in a reverted file is absent from the tree that
// control builds, so putting the header const or the counter here instead of
// there is what lets the control fail on "the header is missing" rather than on
// `undefined: noEnvelopeIn`.
//
// THIS FILE DEPENDS ON NOTHING in http.go, log.go, mailbox.go, scanhub.go or
// retention.go -- it reads Message and the standard library only. It does read
// attributionIn's own notion of the unattributed bucket (a record with no
// withheld flag and no well-formed signer key), and it calls validSignerKey,
// which lives beside the other three in attribution_surface.go. That is a call
// in the direction of the file the control reverts, and it resolves: the pre-fix
// blob declares validSignerKey too (its control asserts as much).

// noEnvelopeHeader counts the subset of X-Spore-Signer-Unattributed whose
// records STATE that the payload carried no envelope at all.
//
// WHAT THE THREE EXISTING HEADERS LOOK LIKE FROM A DASHBOARD. `unattributed`
// says how many records this mailbox cannot attribute to a signer. On DERO that
// number folds two populations whose remedies are opposite, and the CLI has
// said so since cmd/spore/mailbox_note_names_both_populations_test.go:
//
//	a native whisper   this chain's own format. The wallet encrypts to the
//	                   recipient itself, so there is no envelope, no signer can
//	                   exist, and no pin could ever cover it. Nothing to act on.
//	an injected payload an unsigned thing somebody posted to a public chain.
//	                   That is what an attack attempt looks like.
//
// The aggregate cannot separate them and the CLI now names both rather than
// asserting one. The machine surface asserted NEITHER: it published the total
// and stopped, so a client rendering "3 message(s) cannot be attributed" told
// its operator about an accusation while two of the three were provably the
// chain's own format.
//
// THE SUBSET, NOT A REPLACEMENT. unattributed keeps its exact meaning and its
// exact value; this header states how much of it is the shape no pin can cover.
// Bar 1 of ROADMAP-PRODUCTION.md keeps that residual in words ("the 'delete'
// half holds only where inbox records are signed") and bar 2 repeats it from the
// other side ("CANNOT cover non-envelope DERO mail"); neither was readable from
// the surface a program polls.
//
// WHY THE COMPLEMENT IS NOT NAMED. `no_envelope` false is TWO states -- an
// envelope was present, and envelope-ness was never measured -- and
// Message.NoEnvelope's own doc comment promises a third field
// (`EnvelopeUnstated`) for the second that does not exist in this tree. Calling
// the complement "injected" would be the one-counter-two-populations collapse
// this package keeps closing, exported as an API.
const noEnvelopeHeader = "X-Spore-Signer-NoEnvelope"

// noEnvelopeIn counts records that are BOTH unattributed and stated to carry no
// envelope.
//
// THE ORDER MATCHES attributionIn's, and for the same reason: the withheld test
// comes first there, so a record whose signer was verified and then blanked by
// this mailbox's privacy policy is NOT unattributed and must not be counted
// here either. And a record carrying a well-formed signer key is signed, so
// `no_envelope` beside it is malformed rather than evidence -- counting it would
// hide a signed record inside the bucket whose entire meaning is that no
// signature can exist.
func noEnvelopeIn(msgs []Message) int {
	n := 0
	for _, msg := range msgs {
		if msg.SignerWithheld || validSignerKey(msg.SenderSigPub) {
			continue
		}
		if msg.NoEnvelope {
			n++
		}
	}
	return n
}

// stateNativeFormat writes the fourth header when, and only when, its count is
// nonzero -- absent is not zero, as with the other three.
func stateNativeFormat(w http.ResponseWriter, msgs []Message) {
	if n := noEnvelopeIn(msgs); n > 0 {
		w.Header().Set(noEnvelopeHeader, strconv.Itoa(n))
	}
}
