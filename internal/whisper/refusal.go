package whisper

import "github.com/liqdmetal/spore/internal/chain"

// RefusalCause names WHY a payload did not decode.
//
// MEASURED before this existed (probe on the tree at ded8ec7): an armed codec
// answered ("", nil, false) for a validly-signed envelope from an UNPINNED
// sender AND for a payload addressed to somebody else. The two were
// indistinguishable from the outside:
//
//	pinned contact (genuine)              ok=true  sigPubLen=32
//	unpinned signer (ours, refused by pin) ok=false sigPubLen=0
//	addressed to someone else (not ours)   ok=false sigPubLen=0
//	REFUSED-BY-PIN : ok=false err=nil
//	NOT-OURS       : ok=false err=nil
//
// So an operator who armed a trust anchor got silence that read exactly like
// "nobody wrote to me". That is the same shape as arming a halt flag nothing
// reads: enforcement that cannot be observed is enforcement the operator
// cannot verify. These causes have OPPOSITE remedies -- pin that signer if you
// trust them, versus ignore the payload, it was never yours -- so they must not
// collapse into one value.
// KnownRefusalCauses returns the closed vocabulary this build can produce.
//
// THE FILE IS BOUNDED BY THIS LIST AND NOTHING ENFORCED IT. `refusals.json`
// is written only from in-memory counts, so in normal operation every key is
// one of these seven -- and `loadRefusals` validated nothing, so a record
// carrying any other key loaded as a genuine refusal.
//
// MEASURED 2026-12-14 with the shipping binary, a mailbox dir whose
// refusals.json held {"sender_not_pinned": 2, "totally_invented_cause": 999}:
//
//     spore.exe mailbox list -dir <that dir>
//     1001 payload(s) were dropped and never reached this inbox:
//         sender_not_pinned=2 totally_invented_cause=999
//
// The real number was TWO. A record this build cannot have written reported
// 999 phantom refusals on the surface whose whole purpose is telling an
// operator why mail was dropped, and the trailer explained only
// `sender_not_pinned`, so nothing on screen said 999 was unaccountable.
//
// Unknown causes are still RENDERED rather than dropped -- an older or newer
// build's record must not silently lose a real count -- but they are now
// rendered as unrecognised, because "999 payloads were dropped" and "999 was a
// cause this build does not define" have opposite remedies (audit the mailbox
// dir versus trust the record).
func KnownRefusalCauses() []RefusalCause {
	return []RefusalCause{
		RefusalNotEnvelope, RefusalNoKey, RefusalUndecryptable,
		RefusalUnsigned, RefusalUnpinned, RefusalInner, RefusalUnreported,
	}
}

// IsKnownRefusalCause reports whether c is in this build's vocabulary.
// RefusalNone is not a cause and is not a member.
func IsKnownRefusalCause(c RefusalCause) bool {
	for _, known := range KnownRefusalCauses() {
		if known == c {
			return true
		}
	}
	return false
}

type RefusalCause string

const (
	// RefusalNone means the payload decoded. It is never a refusal.
	RefusalNone RefusalCause = ""

	// RefusalNotEnvelope: not a signed envelope at all (DERO native whisper,
	// an SC msg, plaintext). Remedy: none -- it was never an envelope.
	RefusalNotEnvelope RefusalCause = "not_an_envelope"

	// RefusalNoKey: this codec holds no receive key, so nothing can be opened.
	// Remedy: pass -key.
	RefusalNoKey RefusalCause = "no_receive_key"

	// RefusalUndecryptable: the envelope did not authenticate for us.
	//
	// FOUR SITUATIONS SHARE THIS CAUSE AND THE FORMAT CANNOT TELL THEM APART.
	// MEASURED 2026-12-03 at 6fea424 by driving the real codec over four
	// payloads built with the repo's own fixture idiom:
	//
	//   forged signature byte      cause="undecryptable"  ErrSig
	//   envelope for a stranger    cause="undecryptable"  ErrSig
	//   clobbered ciphertext       cause="undecryptable"  ErrSig
	//   opened with a wrong key    cause="undecryptable"  ErrSig
	//
	// They are inseparable BY CONSTRUCTION, not by oversight: the signed
	// transcript binds OUR public key, so an envelope built for another
	// recipient fails the same check a forgery fails, and `openSigned` verifies
	// the signature BEFORE it decrypts. There is no field left to branch on.
	//
	// So this cause may say "it did not authenticate" and NOTHING MORE. It must
	// not name one remedy, which is what it used to do ("the sender used the
	// wrong recipient key") -- true of one of the four and wrong about the
	// other three, where the useful action is to check the channel rather than
	// to ask the sender for different keys.
	RefusalUndecryptable RefusalCause = "undecryptable"

	// RefusalUnsigned: strict mode refused a legacy unsigned envelope that DID
	// decrypt. Remedy: the sender must sign.
	RefusalUnsigned RefusalCause = "unsigned_envelope"

	// RefusalUnpinned: the envelope is valid, signed, ours, and its signer is
	// NOT in the armed allowlist. This is ENFORCEMENT WORKING, not a fault, and
	// it is the one cause that must never be silent.
	RefusalUnpinned RefusalCause = "sender_not_pinned"

	// RefusalInner: the envelope opened but the inner codec declined the
	// plaintext.
	RefusalInner RefusalCause = "inner_codec_rejected"

	// RefusalUnreported: the codec cannot explain itself. Kept DISTINCT from
	// RefusalNone so "no cause was reported" is never read as "no refusal".
	RefusalUnreported RefusalCause = "cause_unreported"
)

// RefusalExplainer is implemented by a codec that can say why a payload did not
// decode. A codec that does not implement it leaves the cause Unreported,
// which a caller must keep distinct from a successful decode.
type RefusalExplainer interface {
	// TextRefusalCause reports why DecodeText would refuse p. It returns
	// RefusalNone when p decodes, and must never be used in place of an actual
	// decode attempt.
	//
	// THE ARGUMENT IS chain.Payload, NOT []byte, AND THAT IS A MEASURED FIX.
	// MEASURED 2026-12-09 at 61042ed: this interface declared `p []byte` while
	// the only codec that implements it -- secure.Codec, at
	// internal/secure/codec.go:314 -- declares `TextRefusalCause(p
	// chain.Payload) whisper.RefusalCause`. chain.Payload is a NAMED type
	// (`type Payload []byte`), and a method taking a named type does not satisfy
	// an interface method taking the underlying type. So the interface was
	// UNIMPLEMENTABLE by any codec in this tree, and a compile-time assertion
	// proved it:
	//
	//   cannot use (*Codec)(nil) (value of type *Codec) as
	//   whisper.RefusalExplainer value: *Codec does not implement
	//   whisper.RefusalExplainer (wrong type for method TextRefusalCause)
	//        have TextRefusalCause(chain.Payload) whisper.RefusalCause
	//        want TextRefusalCause([]byte) whisper.RefusalCause
	//
	// That is why the refusal surface could have existed and still been
	// unreachable: even a caller that typed the assertion would have got
	// `canExplain == false` for the only codec that has the method at all, and
	// every refusal would have stayed silent. The declaration was also
	// inconsistent with its own package -- DecodeText and DecodePointer in the
	// Codec interface above both take chain.Payload.
	TextRefusalCause(p chain.Payload) RefusalCause
}
