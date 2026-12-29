// SecureCodec wraps a base codec (canonical or DERO) so that every payload the
// chain carries is a SIGNED, E2E-encrypted envelope, never plaintext. This is
// the hardening that makes EVM/XMR (public calldata/payment-id) as private as
// DERO's native encryption — and, in strict mode (the default for public
// chains), makes impersonation and plaintext injection impossible: only
// sender-signed v2 envelopes decode.
package secure

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/whisper"
)

// ErrNoKey is returned when the codec is missing a needed key.
var ErrNoKey = errors.New("secure: codec missing key (sender needs -key and -peer-pub; receiver needs -key)")

// Codec is a secure wrapper around a base whisper.Codec.
//
// For SENDING it needs our priv (senderKey) + the recipient's pub
// (recipientPub); the envelope is signed with the Ed25519 key derived from
// senderKey. For RECEIVING it needs our priv to decrypt + verify; the
// recipient pub is unused on receive.
//
// Receive strictness:
//
//   - strict=true (default, NewRecvCodec): ONLY kind-0xE1 signed envelopes
//     decode. Anything else — legacy 0xE0 envelopes, canonical plaintext, a
//     DERO native payload — is refused. This is the public-chain posture: an
//     attacker who sees your calldata cannot inject unsigned messages into
//     your inbox.
//   - strict=false (NewRecvCodecLegacy): signed envelopes, legacy envelopes,
//     and non-envelope payloads (passing through to the inner codec) all
//     decode. Use ONLY where the inner codec's secrecy is native and trusted
//     (DERO's point-to-point payload encryption) or for explicit migration.
type Codec struct {
	// inner is the plaintext codec used to build/parse the cleartext payload
	// inside the envelope.
	inner whisper.Codec
	// senderKey is our persistent X25519 private key (for sending).
	senderKey []byte
	// recipientPub is the target's public key (for sending).
	recipientPub []byte
	// strict: refuse anything but a signed v2 envelope on receive.
	strict bool
	// requirePinned denies every signer unless it is in pinned, including the
	// empty-list case. Product receive paths use this to fail closed at first
	// contact; library callers retain the opt-in Pin behaviour unless they set it.
	requirePinned bool
	// requireSigner denies legacy/native payloads that have no envelope signer.
	// This is used by DERO receive paths unless the operator explicitly opts in.
	requireSigner bool
	// pinned is the recipient's contact list of Ed25519 sender signing keys
	// (hex). When non-empty, ONLY envelopes signed by a pinned key decode —
	// this is what turns signature validity into attribution (T1): Mallory
	// can sign with her own key, but her mail simply never arrives once the
	// recipient pins who they accept. Empty = accept any valid signature.
	pinned map[string]bool
}

// ErrBadPin is returned by Pin for an argument that cannot be a sender's
// Ed25519 public key. See Pin for why a malformed pin is a refusal rather than
// a best-effort registration.
var ErrBadPin = errors.New("secure: pin is not a 32-byte Ed25519 key (raw or 64-char hex)")

// Pin adds a sender's Ed25519 signing public key (from SigPubOf, hex or raw —
// raw 32-byte is accepted and hex-encoded internally) to the accept list.
// Once at least one key is pinned, unpinned senders are refused. Pass the hex
// 'sig' line printed by keygen / msg keygen.
//
// THE ARGUMENT IS CANONICALIZED, because arming the list with a value that can
// never match silently refuses EVERY message, including the pinned contact's.
// Measured before this fix, on a codec that decodes a real signed envelope:
//
//	pin arg              armed  sender's mail arrives
//	lowercase hex        true   true    <- the only spelling that worked
//	aliceSig (raw 32 B)  true   true
//	UPPERCASE hex        true   false   <- same key, different case
//	" " + hex + " "      true   false   <- same key, pasted with spaces
//	truncated hex (62)   true   false   <- not a key at all
//	31 raw bytes         true   false
//	prose "alice"        true   false
//
// unwrapSender compares against a lowercase hex encoding of the verified
// signer, so any variant that is not exactly that string arms the list and
// then matches nothing. That is the worst shape of failure available here: the
// user believes they pinned Alice and nothing says otherwise, while the inbox
// quietly rejects all mail.
//
// A malformed pin now returns ErrBadPin and leaves the list UNCHANGED rather
// than arming it. Both halves matter, and the trade-off is deliberate: an
// unarmed list still accepts any VALID signature (the documented un-pinned
// behaviour), so ignoring this error is a real mistake — which is why it is an
// error the caller is expected to treat as fatal, not a log line. Refusing to
// arm is still the safer half, because "the operator's pin was mistyped" must
// not be indistinguishable from "the contact's messages are all forged".
func (c *Codec) Pin(sigPub []byte) error {
	key, err := canonicalPin(sigPub)
	if err != nil {
		return err
	}
	if c.pinned == nil {
		c.pinned = map[string]bool{}
	}
	c.pinned[key] = true
	return nil
}

// RequirePinnedSender makes an empty pin list reject every signed sender.
// Without this policy, the library's compatibility default attributes any
// valid signer until the caller pins at least one contact.
func (c *Codec) RequirePinnedSender() { c.requirePinned = true }

// RequireSignedSender refuses payloads that have no signed envelope, including
// native DERO whispers and legacy unsigned envelopes.
func (c *Codec) RequireSignedSender() { c.requireSigner = true }

// canonicalPin normalizes a pin to the exact lowercase-hex form unwrapSender
// compares against, or reports why it cannot be one.
func canonicalPin(sigPub []byte) (string, error) {
	// RAW 32 BYTES ARE CHECKED BEFORE ANY TRIMMING.
	//
	// bytes.TrimSpace strips leading and trailing WHITESPACE BYTE VALUES, and an
	// Ed25519 public key is 32 arbitrary bytes. A key whose first or last byte
	// happens to be 0x09-0x0d, 0x20, or (as UTF-8) 0x85/0xa0 was therefore
	// silently SHORTENED to 31 bytes and REFUSED. Measured over 20,000 keys from
	// crypto.GenerateKey: 937 refused, 4.68%.
	//
	// Trimming exists to forgive a hex string pasted with stray spaces -- the
	// shape docs/SENDER_AUTH.md tells a user to copy. It must never reinterpret a
	// BINARY key, whose bytes are not text and carry no notion of padding.
	//
	// This fails closed (the caller gets ErrBadPin), which is why it survived: a
	// security control that refuses is not a security hole, it is a control that
	// refuses 1 key in 21 -- and it made the forged-sender test flaky at exactly
	// that rate, because that test armed a pin and ignored the error.
	if len(sigPub) == ed25519.PublicKeySize {
		enc := make([]byte, 64)
		hex.Encode(enc, sigPub)
		return string(enc), nil
	}
	trimmed := bytes.TrimSpace(sigPub)
	if len(trimmed) == ed25519.PublicKeySize {
		enc := make([]byte, 64)
		hex.Encode(enc, trimmed)
		return string(enc), nil
	}
	if len(trimmed) != 64 {
		return "", fmt.Errorf("%w: got %d bytes, want 32 raw or 64 hex",
			ErrBadPin, len(trimmed))
	}
	lower := strings.ToLower(string(trimmed))
	raw, err := hex.DecodeString(lower)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return "", fmt.Errorf("%w: 64 bytes that are not hex", ErrBadPin)
	}
	return lower, nil
}

// PinnedKeyCount reports how many DISTINCT sender keys this codec will compare
// a signer against — the size of the accept list, not the number of pins it was
// handed.
//
// IT EXISTS BECAUSE THE CALLER WAS PUBLISHING THE OTHER NUMBER. Pin() writes
// into a map keyed by the canonical hex form, so two spellings of one key (hex
// and raw 32 bytes) collapse to a single entry, and an operator who pinned Alice
// once and copy-pasted the same line again holds an accept list of ONE key. The
// mailbox announced "2 key(s)" for that list, because it printed len(pins) —
// the arguments — while the enforcement it was describing compared against one.
//
// The published figure is the one that has to be checkable against what the
// codec does, so the caller asks the codec rather than counting its own input.
func (c *Codec) PinnedKeyCount() int {
	return len(c.pinned)
}

// CanonicalPinKeys canonicalizes each pin exactly as Pin does and returns the
// DISTINCT keys in the order first seen, or the first refusal.
//
// A caller that cannot build a codec — reportArmState reads pins.json
// directly to describe a mailbox it is not arming — still has to publish a key
// count that agrees with the codec it is describing. Runnning the same
// canonicalization is how the two agree by construction instead of by a comment
// promising they do.
func CanonicalPinKeys(pins []string) ([]string, error) {
	seen := make(map[string]bool, len(pins))
	out := make([]string, 0, len(pins))
	for _, pin := range pins {
		key, err := canonicalPin([]byte(pin))
		if err != nil {
			return nil, err
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out, nil
}

// NewCodec builds a secure codec over inner. senderKey is required (the sender
// encrypts and signs with it; the receiver decrypts and verifies with it).
// recipientPub is required for sending but may be nil when only receiving.
// The codec is created in NON-strict mode; prefer NewSendCodec/NewRecvCodec.
func NewCodec(inner whisper.Codec, senderKey []byte, recipientPub []byte) *Codec {
	return &Codec{inner: inner, senderKey: senderKey, recipientPub: recipientPub, strict: false}
}

// NewSendCodec is a convenience: sender-only codec (encrypt + sign to
// recipientPub).
func NewSendCodec(inner whisper.Codec, senderKey, recipientPub []byte) (*Codec, error) {
	if len(senderKey) != 32 || len(recipientPub) != 32 {
		return nil, fmt.Errorf("%w: send needs 32-byte -key and -peer-pub", ErrNoKey)
	}
	return &Codec{inner: inner, senderKey: senderKey, recipientPub: recipientPub, strict: false}, nil
}

// NewRecvCodec builds a STRICT receiver-only codec (decrypt + verify with our
// key): only kind-0xE1 signed envelopes decode. This is the default for
// public-chain inboxes — plaintext and legacy payloads are refused, closing
// the injection hole.
func NewRecvCodec(inner whisper.Codec, ourKey []byte) (*Codec, error) {
	if len(ourKey) != 32 {
		return nil, fmt.Errorf("%w: recv needs 32-byte -key", ErrNoKey)
	}
	return &Codec{inner: inner, senderKey: ourKey, strict: true}, nil
}

// NewRecvCodecLegacy builds a receiver-only codec that also accepts legacy
// unsigned envelopes and non-envelope payloads via the inner codec. Use only
// where the inner codec's secrecy is native and trusted (DERO) or for
// explicit migration windows.
func NewRecvCodecLegacy(inner whisper.Codec, ourKey []byte) (*Codec, error) {
	c, err := NewRecvCodec(inner, ourKey)
	if err != nil {
		return nil, err
	}
	c.strict = false
	return c, nil
}

// EncodeText implements whisper.Codec: encrypts the canonical text to
// recipientPub (and signs it).
func (c *Codec) EncodeText(text string) (chain.Payload, error) {
	if c.recipientPub == nil {
		return nil, ErrNoKey
	}
	plain, err := c.inner.EncodeText(text)
	if err != nil {
		return nil, err
	}
	return Encrypt(c.senderKey, c.recipientPub, plain)
}

// EncodePointer implements whisper.Codec.
func (c *Codec) EncodePointer(ephPub, bodyCID [32]byte) (chain.Payload, error) {
	if c.recipientPub == nil {
		return nil, ErrNoKey
	}
	plain, err := c.inner.EncodePointer(ephPub, bodyCID)
	if err != nil {
		return nil, err
	}
	return Encrypt(c.senderKey, c.recipientPub, plain)
}

// DecodeText implements whisper.Codec: decrypts and verifies an envelope, then
// decodes text. In strict mode, only signed envelopes decode.
func (c *Codec) DecodeText(p chain.Payload) (string, bool) {
	plain, ok := c.unwrap(p)
	if !ok {
		return "", false
	}
	return c.inner.DecodeText(plain)
}

// DecodeTextSender is DecodeText plus sender attribution: on success it also
// returns the Ed25519 public key the envelope was signed with, which the
// recipient pins against their contact list (the signature proves the message
// was minted by the holder of that identity; the pinning decision is the
// recipient's). sigPub is nil for legacy unsigned envelopes.
func (c *Codec) DecodeTextSender(p chain.Payload) (text string, senderSigPub []byte, ok bool) {
	plain, sigPub, ok := c.unwrapSender(p)
	if !ok {
		return "", nil, false
	}
	text, tok := c.inner.DecodeText(plain)
	return text, sigPub, tok
}

// DecodeTextSenderCause is DecodeTextSender plus the reason on refusal, in ONE
// pass over the payload.
//
// The single pass is the point. A caller that decoded and then asked
// TextRefusalCause why a refusal happened would run Open() twice, doubling the
// X25519+AEAD work on exactly the payloads an attacker controls the volume of.
func (c *Codec) DecodeTextSenderCause(p chain.Payload) (text string, senderSigPub []byte, cause whisper.RefusalCause) {
	plain, sigPub, cause := c.unwrapSenderCause(p)
	if cause != whisper.RefusalNone {
		return "", nil, cause
	}
	text, ok := c.inner.DecodeText(plain)
	if !ok {
		return "", nil, whisper.RefusalInner
	}
	return text, sigPub, whisper.RefusalNone
}

// DecodePointerSenderCause mirrors DecodeTextSenderCause for body pointers.
func (c *Codec) DecodePointerSenderCause(p chain.Payload) (ephPub, bodyCID [32]byte, senderSigPub []byte, cause whisper.RefusalCause) {
	plain, sigPub, cause := c.unwrapSenderCause(p)
	if cause != whisper.RefusalNone {
		return [32]byte{}, [32]byte{}, nil, cause
	}
	eph, cid, ok := c.inner.DecodePointer(plain)
	if !ok {
		return [32]byte{}, [32]byte{}, nil, whisper.RefusalInner
	}
	return eph, cid, sigPub, whisper.RefusalNone
}

// DecodePointer implements whisper.Codec.
func (c *Codec) DecodePointer(p chain.Payload) ([32]byte, [32]byte, bool) {
	plain, ok := c.unwrap(p)
	if !ok {
		return [32]byte{}, [32]byte{}, false
	}
	return c.inner.DecodePointer(plain)
}

// DecodePointerSender is DecodePointer plus sender attribution (see
// DecodeTextSender).
func (c *Codec) DecodePointerSender(p chain.Payload) (ephPub, bodyCID [32]byte, senderSigPub []byte, ok bool) {
	plain, sigPub, ok := c.unwrapSender(p)
	if !ok {
		return [32]byte{}, [32]byte{}, nil, false
	}
	eph, cid, tok := c.inner.DecodePointer(plain)
	return eph, cid, sigPub, tok
}

// unwrap decrypts p, enforcing the codec's strictness policy.
func (c *Codec) unwrap(p chain.Payload) ([]byte, bool) {
	plain, _, ok := c.unwrapSender(p)
	return plain, ok
}

// unwrapSender decrypts p and returns the sender's signing key when the
// payload is a signed envelope, enforcing the strictness policy.
func (c *Codec) unwrapSender(p chain.Payload) (plain, senderSigPub []byte, ok bool) {
	plain, senderSigPub, cause := c.unwrapSenderCause(p)
	return plain, senderSigPub, cause == whisper.RefusalNone
}

// RefusalCause reports WHY DecodeText would refuse p, so a caller can tell a
// pin refusal apart from a payload that was never ours.
//
// MEASURED before this existed (probe at ded8ec7): an armed codec answered
// ("", nil, false) for BOTH a validly-signed envelope from an unpinned sender
// and a payload addressed to somebody else. An operator who armed a contact
// list therefore could not distinguish "enforcement is working and refusing an
// impostor" from "nobody wrote to me" -- the two have opposite remedies, which
// is exactly the class this package already refuses to collapse elsewhere.
func (c *Codec) TextRefusalCause(p chain.Payload) whisper.RefusalCause {
	_, _, cause := c.unwrapSenderCause(p)
	return cause
}

// PayloadIsEnvelope implements whisper.EnvelopeAwareCodec: reports whether p
// arrived inside a container that COULD carry a signature, as opposed to a
// payload the chain itself encrypted (a DERO native whisper) or plaintext.
//
// This reads the kind byte and nothing else, so it cannot fail and needs no key:
// the question is about the SHAPE of the bytes, not their contents. A codec that
// stays silent about envelope-ness leaves the record unstated, which is honest;
// guessing here would put a value on a record that never measured it.
func (c *Codec) PayloadIsEnvelope(p chain.Payload) bool {
	return HasEnvelopeKind(p)
}

// unwrapSenderCause is the single place that decides whether a payload decodes,
// and names the reason when it does not.
func (c *Codec) unwrapSenderCause(p chain.Payload) (plain, senderSigPub []byte, cause whisper.RefusalCause) {
	if !HasEnvelopeKind(p) {
		// Not an envelope (e.g. DERO native plaintext whisper, or an SC msg).
		// STRICT mode refuses it outright; legacy mode passes it through so
		// the inner codec can try.
		if c.strict {
			return nil, nil, whisper.RefusalNotEnvelope
		}
		if c.requireSigner {
			return nil, nil, whisper.RefusalUnsigned
		}
		return p, nil, whisper.RefusalNone
	}
	if c.senderKey == nil {
		return nil, nil, whisper.RefusalNoKey
	}
	plain, sigPub, err := Open(c.senderKey, p)
	if err != nil {
		return nil, nil, whisper.RefusalUndecryptable
	}
	// STRICT mode additionally refuses legacy unsigned envelopes even though
	// they decrypt: on a public chain an unsigned payload is an injection
	// attempt, not an old friend.
	if c.strict && !HasSignedKind(p) {
		return nil, nil, whisper.RefusalUnsigned
	}
	// Contact pinning: when the recipient has pinned any sender keys, only
	// envelopes signed by a pinned identity decode at all. This enforces
	// attribution instead of merely exposing it.
	if c.requireSigner && sigPub == nil {
		return nil, nil, whisper.RefusalUnsigned
	}
	if len(c.pinned) > 0 || c.requirePinned {
		if sigPub == nil {
			return nil, nil, whisper.RefusalUnsigned
		}
		hexKey := make([]byte, 64)
		hex.Encode(hexKey, sigPub)
		if !c.pinned[string(hexKey)] {
			// ENFORCEMENT WORKING. This is the one refusal that must never be
			// silent: the sender is a real, validly-signing identity that the
			// operator did not pin, and the mail was therefore thrown away.
			return nil, nil, whisper.RefusalUnpinned
		}
	}
	return plain, sigPub, whisper.RefusalNone
}

// PubKeyOf derives the public half of a 32-byte X25519 private key (for
// keygen output / display).
func PubKeyOf(priv []byte) ([]byte, error) {
	kp, err := crypto.KeyPairFromPriv(priv)
	if err != nil {
		return nil, err
	}
	return kp.Pub, nil
}
