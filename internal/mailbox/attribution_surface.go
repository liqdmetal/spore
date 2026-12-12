package mailbox

import (
	"net/http"
	"strconv"
)

// THE SIGNER-ATTRIBUTION COUNTS LIVE HERE, NOT IN http.go, FOR THE REASON THE
// RETENTION FATE DOES: this package's negative controls compile the WHOLE
// package against an overlay that reverts http.go to a pinned pre-fix blob. A
// symbol declared in an overlaid file is absent from the tree a control builds,
// so the control dies of `undefined: stateAttribution` -- a build error that
// measures nothing. A symbol in a file no overlay reverts survives; the
// reverted handleList simply does not call it, and an unreferenced function is
// legal Go.
//
// THIS FILE DEPENDS ON NOTHING DECLARED IN http.go OR log.go, which is the
// second half of the same trap: overlays revert log.go too, to blobs that carry
// neither FutureStamped nor MaxClockSkew. Everything here is read off the
// Message record plus the standard library.

// THE DEFECT THIS REMOVES. `spore mailbox list` states, in words, how much of
// the inbox above carries no verified signer -- attributionTally and
// unattributedDeliveryNote, cmd/spore/mailboxcmd.go. The surface a PROGRAM
// reads said nothing about it at all. MEASURED 2026-12-23 at HEAD e41f277: grep
// for SenderSigPub / SignerWithheld / NoEnvelope / attribution in
// internal/mailbox/http.go returns ZERO hits, so a hosted client polling /list
// received a bare JSON array in which a DERO native whisper, an injected
// unsigned payload and a verified signed envelope are byte-for-byte
// indistinguishable at the field level.
//
// That is bar 2 of ROADMAP-PRODUCTION.md -- "You can prove a message came from
// the person you think it did" -- stated on the CLI and unstated on the machine
// surface, which is the same one-defect-two-surfaces shape as the skip, undated
// and refusal headers beside it. A client that cannot see the split cannot tell
// its operator that part of the inbox is unattributable, and the three states
// have OPPOSITE remedies: a signed record needs no action, a withheld one is
// this mailbox's own -privacy policy working, and an unattributed one is either
// the chain's native format or an injection.
//
// A HEADER, NOT A BODY CHANGE, for the reason the neighbouring headers are: the
// body is a bare JSON array of Message and every client in the wild decodes it
// into []Message. Wrapping it to carry counts would break all of them to report
// a fact about the same records.
//
// ABSENT IS NOT ZERO. Each header is set only when its count is nonzero, so a
// fully signed inbox sends none of them and a client can tell "nothing
// unattributed" from "this server does not report".
//
// THREE COUNTERS, NOT ONE. A single "unauthenticated" total would fold the
// withheld population -- which this mailbox de-identified on purpose, after a
// signature verified -- into the unattributed one, and the sentence the CLI was
// taught to avoid is exactly that collapse: it told an operator their mail was
// unsigned when the policy had merely declined to retain WHO signed it.
const (
	// signedHeader counts records carrying a well-formed Ed25519 signer key.
	signedHeader = "X-Spore-Signer-Signed"
	// withheldHeader counts records whose signer verified at delivery and was
	// then blanked by this mailbox's own privacy policy.
	withheldHeader = "X-Spore-Signer-Withheld"
	// unattributedHeader counts records with no verified signer at all. On this
	// chain that holds TWO populations the record cannot separate -- a native
	// whisper, which carries no envelope and so never had a signer, and an
	// unsigned payload somebody injected. `mailbox get` states which per
	// record; this header states how many, and the count is the aggregate the
	// CLI publishes for the same reason.
	unattributedHeader = "X-Spore-Signer-Unattributed"
)

// validSignerKey reports whether s is a hex-encoded 32-byte Ed25519 public key,
// which is the only shape this mailbox ever STORES as a verified signer (see
// encodeSigPub, which returns "" for any other length).
//
// IT IS SPELLED HERE RATHER THAN IMPORTED, and that is a real constraint rather
// than a preference: the CLI's copy (validSenderSigPub in cmd/spore) lives in
// package main and cannot be imported by this package. A second spelling is the
// two-parsers hazard, so the drift is pinned by a test that reads both sources
// and requires the two length constants to agree -- not by a comment asking
// future editors to be careful.
func validSignerKey(s string) bool {
	if len(s) != signerKeyHexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// signerKeyHexLen is the hex length of a 32-byte Ed25519 public key. It must
// equal the CLI's ed25519HexLen; the drift pin asserts it.
const signerKeyHexLen = 64

// attributionIn splits a response's records into the three states above.
//
// THE ORDER IS THE FIX, not an accident of writing. sanitize() sets
// SignerWithheld and THEN blanks SenderSigPub, so an honest withheld record has
// an empty key and this order cannot touch it. A record carrying BOTH the flag
// and a key value cannot come from that producer -- it is MALFORMED -- and
// `mailbox get` says so for the same bytes. It counts as withheld here because
// the flag is the only assertion the producer ever makes honestly, and because
// the CLI's tally already resolves the collision this way; two surfaces must not
// resolve one record two ways.
//
// A record with a key that does NOT parse is unattributed, not signed: the
// presence of 64 bytes is not evidence that a signature verified, and
// validSignerKey is the same shape encodeSigPub could have produced.
func attributionIn(msgs []Message) (signed, withheld, unattributed int) {
	for _, msg := range msgs {
		switch {
		case msg.SignerWithheld:
			withheld++
		case validSignerKey(msg.SenderSigPub):
			signed++
		default:
			unattributed++
		}
	}
	return signed, withheld, unattributed
}

// stateAttribution writes the three headers when, and only when, their counts
// are nonzero. Called AFTER the read that produced the body, so the counts
// describe this response and not a previous one.
func stateAttribution(w http.ResponseWriter, msgs []Message) {
	signed, withheld, unattributed := attributionIn(msgs)
	if signed > 0 {
		w.Header().Set(signedHeader, strconv.Itoa(signed))
	}
	if withheld > 0 {
		w.Header().Set(withheldHeader, strconv.Itoa(withheld))
	}
	if unattributed > 0 {
		w.Header().Set(unattributedHeader, strconv.Itoa(unattributed))
	}
}
