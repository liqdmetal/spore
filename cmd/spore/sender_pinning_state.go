package main

// THE MACHINE SURFACE COULD NOT STATE WHETHER SENDER PINNING WAS ARMED.
//
// armPins (mailboxcmd.go) turns the recipient's -pin flags and pins.json into
// enforcement and ANNOUNCES it: "sender pinning ARMED -- N key(s); mail signed
// by any other key will not decode", or the unpinned default's own NOT ARMED
// line. Both are log lines, so both reach the operator of the PROCESS and
// neither reaches a client polling /list.
//
// The two states mean opposite things about every record in that body. Under an
// armed pin, an unpinned signer's mail was REFUSED before it became a record, so
// the signers present have been vetted and "from X" is an authentication.
// Unarmed -- the documented default -- any validly-signed envelope is accepted,
// so the same field is an attribution and nothing more. A hosted client told its
// operator "signed by X" in both cases and could not learn which one it held.
//
// This file is the seam: it reads the codec the daemons already built and puts
// its accept-list size on the request, where mailbox.stateSenderPinning states it
// on /list and /get.
//
// IT IS A SEPARATE FILE because two call sites need it, and because the count
// must be READ OFF THE CODEC rather than counted from the arguments -- the
// lesson armPins already carries (see mailbox.PinnedSendersOf).

import (
	"net/http"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// pinnedSendersIn reports how many DISTINCT sender keys this daemon's codec will
// accept, or a negative value when the codec cannot state an accept list.
//
// THE NEGATIVE IS NOT ZERO. Every shipped daemon builds a *secure.Codec, which
// can answer; the unknown branch covers a surface built on a bare whisper codec,
// where "unarmed" would be a confident wrong answer about a question that does
// not apply.
func pinnedSendersIn(c interface{}) int {
	return mailbox.PinnedSendersOf(c)
}

// statePinning wraps a finished mailbox handler so the two read surfaces state
// the accept-list size beside their records.
//
// WHY IT PUTS THE COUNT ON THE REQUEST INSTEAD OF SETTING THE HEADER HERE. This
// wrapper sits OUTSIDE the bearer-token gate, which lives inside the handler it
// wraps (Mailbox.handler). A wrapper that wrote the header itself would therefore
// write it on the gate's 401 as well, and an unauthenticated prober could learn
// how many contacts the operator has pinned -- the who-talks-to-whom metadata a
// hosted mailbox promises not to expose. The count travels on the request and is
// written by mailbox.stateSenderPinning inside /list and /get, i.e. after the
// gate, exactly where the neighbouring read-surface headers are written.
//
// IT NEVER CHANGES A RESPONSE BODY OR STATUS, only whether one header appears, so
// every client already decoding these routes is unaffected.
func statePinning(next http.Handler, pinned int) http.Handler {
	if pinned < 0 {
		// This path cannot state an accept list. Returning the handler untouched
		// is the honest result and keeps the response byte-identical to the
		// pre-change one, rather than shipping a wrapper that publishes a
		// confident "0".
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(
			mailbox.WithPinnedSenders(r.Context(), pinned)))
	})
}
