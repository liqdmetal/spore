package whisper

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

	// RefusalUndecryptable: envelope-shaped and addressed to us in form, but it
	// did not open under our key. Remedy: the sender used the wrong recipient
	// key.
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
	TextRefusalCause(p []byte) RefusalCause
}
