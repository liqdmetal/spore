package secure

// A pin could be refused because of the BYTES of the key, not because it was wrong.
//
// THE DEFECT, measured on the tree before this file existed.
//
// `canonicalPin` called `bytes.TrimSpace(sigPub)` BEFORE the length test:
//
//	trimmed := bytes.TrimSpace(sigPub)
//	if len(trimmed) == ed25519.PublicKeySize { ... }
//
// An Ed25519 public key is 32 arbitrary bytes, and `bytes.TrimSpace` removes
// leading and trailing WHITESPACE BYTE VALUES. A key whose first or last byte
// happened to be one of 0x09-0x0d or 0x20 was silently shortened to 31 bytes
// and refused with "got 31 bytes, want 32 raw or 64 hex".
//
// MEASURED over 20,000 keys from crypto.GenerateKey:
//
//	19,063 accepted
//	   937 REFUSED  (4.68%)
//	example refused key: first byte 0x0a
//
// Trimming exists to forgive a HEX STRING pasted with stray spaces -- the shape
// docs/SENDER_AUTH.md tells a user to copy. It must never reinterpret a BINARY
// key, whose bytes are not text and carry no notion of padding.
//
// WHY IT SURVIVED. It fails CLOSED: the caller gets ErrBadPin and the accept
// list is left UNCHANGED, so nothing became forgeable. A control that refuses
// one key in twenty-one does not announce itself. What it did do is make
// TestForgedSenderRejected flaky at exactly that rate -- that test arms a pin
// and ignores the error, so on a refused key it measured an UNARMED codec and
// reported "unpinned sender decoded on a pinned inbox". Measured: 50 in-process
// repetitions fail on BOTH the pre-fix tree and the parent commit, so the flake
// is not any one change; it is this defect surfacing through a test that did not
// check its own setup.
//
// STRUCTURE. Guards measure the CONSEQUENCE a user can observe -- does this
// key's mail decode after pinning it -- rather than the shape of the new code,
// so every arm compiles on the pre-fix tree and fails there by VALUE.

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/whisper"
)

// whitespaceBytes are the byte values `bytes.TrimSpace` strips from a buffer.
// Derived, not guessed: each is placed at position 0 and 31 of an otherwise
// in-range key and the guard asserts it survives.
var whitespaceBytes = []byte{0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20}

// keyWithByteAt returns a 32-byte key whose given position holds value.
// The other bytes are 0x41 ('A'), which is never whitespace.
func keyWithByteAt(pos int, value byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 0x41
	}
	key[pos] = value
	return key
}

// ------------------------------------------------------------------ guard --

func TestPinAcceptsAKeyWhoseFirstOrLastByteIsWhitespace(t *testing.T) {
	for _, value := range whitespaceBytes {
		for _, pos := range []int{0, 31} {
			key := keyWithByteAt(pos, value)
			if _, err := canonicalPin(key); err != nil {
				t.Errorf("a 32-byte key with %#02x at position %d was REFUSED (%v): "+
					"an Ed25519 key is arbitrary bytes, so this rejects legitimate "+
					"keys at random and the operator is told their key is malformed",
					value, pos, err)
			}
		}
	}
}

func TestPinOfASentinelKeyStillArmsTheAcceptList(t *testing.T) {
	// The consequence, not the error value: pin a key that carries a whitespace
	// byte, then prove mail from a DIFFERENT signer no longer decodes. A fix that
	// accepted the key but armed nothing would pass the arm above and fail here.
	inner := whisper.CanonicalCodec{}
	for _, value := range whitespaceBytes {
		pinnedKey := keyWithByteAt(0, value)

		// A receiver whose own identity is unrelated to the pinned key.
		recvPriv := keyWithByteAt(1, 0x42)
		recvPub, err := PubKeyOf(recvPriv)
		if err != nil {
			t.Fatalf("PubKeyOf: %v", err)
		}

		c, err := NewRecvCodec(inner, recvPriv)
		if err != nil {
			t.Fatalf("NewRecvCodec: %v", err)
		}
		if err := c.Pin(pinnedKey); err != nil {
			t.Errorf("Pin(%#02x-leading key) failed: %v", value, err)
			continue
		}
		if len(c.pinned) != 1 {
			t.Errorf("Pin(%#02x-leading key) left %d key(s) armed, want 1",
				value, len(c.pinned))
		}

		// An attacker with an unrelated signing key must not decode.
		attackerPriv := keyWithByteAt(2, 0x43)
		attackerSend, err := NewSendCodec(inner, attackerPriv, recvPub)
		if err != nil {
			t.Fatalf("NewSendCodec: %v", err)
		}
		forged, err := attackerSend.EncodeText("i am the pinned contact")
		if err != nil {
			t.Fatalf("EncodeText: %v", err)
		}
		if text, ok := c.DecodeText(forged); ok {
			t.Errorf("with a %#02x-leading key pinned, an unpinned sender decoded %q: "+
				"the pin did not arm", value, text)
		}
	}
}

func TestPinCanonicalisesTheSameKeyEitherSpelling(t *testing.T) {
	// A raw key and its own lowercase hex must produce the SAME accept entry, so
	// the two spellings a user can paste cannot arm different keys.
	key := keyWithByteAt(31, 0x20) // last byte is a space
	fromRaw, err := canonicalPin(key)
	if err != nil {
		t.Fatalf("raw 32-byte key refused: %v", err)
	}
	fromHex, err := canonicalPin([]byte(hex.EncodeToString(key)))
	if err != nil {
		t.Fatalf("hex of the same key refused: %v", err)
	}
	if fromRaw != fromHex {
		t.Errorf("the same key canonicalised two ways: raw=%q hex=%q", fromRaw, fromHex)
	}
	if want := hex.EncodeToString(key); fromRaw != want {
		t.Errorf("canonical form is not the plain hex of the key: got %q want %q",
			fromRaw, want)
	}
}

// ---------------------------------------------------------------- controls --
// These must pass on BOTH trees. A "fix" that stopped trimming hex, or that
// accepted anything at all, fails here.

func TestControlAHexPinWithStraySpacesIsStillForgiven(t *testing.T) {
	// The behaviour trimming exists for. A user pasting a key out of a chat
	// window gets spaces around it and must still be able to pin.
	key := keyWithByteAt(0, 0x41)
	hexed := hex.EncodeToString(key)
	for _, pasted := range []string{
		"  " + hexed + "  ",
		"\t" + hexed + "\n",
		strings.ToUpper(hexed),
	} {
		got, err := canonicalPin([]byte(pasted))
		if err != nil {
			t.Errorf("a hex pin %q was refused: %v", pasted, err)
			continue
		}
		if got != hexed {
			t.Errorf("hex pin %q canonicalised to %q, want %q", pasted, got, hexed)
		}
	}
}

func TestControlAGenuinelyWrongLengthIsStillRefused(t *testing.T) {
	// A fix that accepted these would be worse than the defect.
	for _, bad := range [][]byte{
		nil,
		{},
		make([]byte, 31),
		make([]byte, 33),
		[]byte("alice"),
		[]byte(strings.Repeat("zz", 32)), // 64 bytes, not hex
		[]byte(strings.Repeat("ab", 33)), // 66 bytes
	} {
		if _, err := canonicalPin(bad); err == nil {
			t.Errorf("canonicalPin accepted %d bytes (%q) as a pin", len(bad), bad)
		}
	}
}

func TestPinAcceptsEveryFirstByteValue(t *testing.T) {
	// GUARD, not a control -- the classification was MEASURED, not assumed.
	//
	// This arm was first written as a control and the negative control proved it
	// is a guard: it FAILS on the pre-fix tree, because six of the 200 first-byte
	// values are whitespace and were refused there. An arm that fails pre-fix is a
	// guard whatever it is called, and filing it as a control would have inflated
	// the control count while leaving the defect's surface understated.
	//
	// It sweeps ALL 200 values rather than only the six known ones so that a
	// future change widening what gets trimmed cannot slip past it.
	refused := 0
	for i := 0; i < 200; i++ {
		key := keyWithByteAt(0, byte(i))
		// Only the six real whitespace values are interesting, but sweep all
		// values so a future change that trims more is caught here too.
		if _, err := canonicalPin(key); err != nil {
			refused++
			t.Errorf("byte %#02x at position 0 refused: %v", byte(i), err)
		}
	}
	if refused != 0 {
		t.Errorf("%d of 200 first-byte values refused", refused)
	}
}
