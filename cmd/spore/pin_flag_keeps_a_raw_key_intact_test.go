package main

// T1 sender authentication: the RAW-KEY half of the pin path.
//
// THE GAP. internal/secure/codec.go:111 documents a measured defect and its fix:
//
//	`canonicalPin` called `bytes.TrimSpace(sigPub)` BEFORE the length test. A key
//	whose first or last byte happens to be 0x09-0x0d, 0x20, or (as UTF-8)
//	0x85/0xa0 was therefore silently SHORTENED to 31 bytes and REFUSED. Measured
//	over 20,000 keys: 937 refused, 4.68%.
//
//	"Trimming exists to forgive a hex string pasted with stray spaces ... It must
//	never reinterpret a BINARY key, whose bytes are not text."
//
// canonicalPin now tests the raw 32-byte length FIRST. The flag layer above it
// never got that rule, and it runs EARLIER. `repeatedPins.Set` and
// `pinsFromFlags` both call strings.TrimSpace on the value before it is handed
// to Pin, so a raw 32-byte key is damaged before canonicalPin's raw-byte check
// can ever see it. Fixing the inner function while the outer one strips the
// bytes is fixing the second of two trims.
//
// WHY IT MATTERS, and it is the same worst shape canonicalPin names: Pin is
// reached through armPins, which treats ErrBadPin as FATAL. So the operator who
// pasted a real key is told "-pin ... is not a usable sender key" and the
// receiver does not start. Fail-closed, not a hole -- but one key in ~21 is
// unusable with an error message that blames the key rather than the trimmer,
// and the operator has no way to tell that from a genuinely mistyped pin.
//
// REACHABILITY, stated honestly. A command line cannot easily carry raw bytes,
// but `flag.FlagSet.Set` can (tests, config loaders, a GUI wrapper), and the
// read path pinsFromFlags is written to accept a plain string flag too -- the
// shape the msg-recv pin rig uses. The fix is not "support binary flags"; it is
// "the trim must be the same rule in all three places", which is the invariant
// canonicalPin's own comment states.
//
// STRUCTURE. Every arm drives the SHIPPED reader (pinsFromFlags) and the
// SHIPPED arming path (secure.Codec.Pin), then measures what an operator can
// observe: is the key accepted, and does the pinned sender's mail still decode.
// Nothing here names a symbol the fix adds, so every arm compiles on the
// pre-fix tree and fails there by BEHAVIOUR.

import (
	"flag"
	"testing"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// rawKeyWithWhitespaceEdges builds a 32-byte pin whose FIRST and LAST bytes are
// whitespace byte values, so any trim of the value shortens it to 30 bytes.
// Interior bytes are non-whitespace so the two edges are the only trim targets.
func rawKeyWithWhitespaceEdges(first, last byte) []byte {
	key := make([]byte, 32)
	for i := 1; i < 31; i++ {
		key[i] = byte(0x41 + (i % 26)) // 'A'..'Z', never whitespace
	}
	key[0] = first
	key[31] = last
	return key
}

// pinsThroughShippedReader registers -pin the way the shipped receive paths do
// (repeatedPins, text) and reads the values back with pinsFromFlags.
func pinsThroughShippedReader(t *testing.T, value string) []string {
	t.Helper()
	var pins repeatedPins
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	fs.Var(&pins, "pin", "pin a sender's Ed25519 signing key")
	if err := fs.Set("pin", value); err != nil {
		t.Fatalf("set pin: %v", err)
	}
	return pinsFromFlags(fs)
}

// pinsThroughPlainStringFlag is the OTHER registration shape pinsFromFlags
// documents support for: a plain string flag under the same name.
func pinsThroughPlainStringFlag(t *testing.T, value string) []string {
	t.Helper()
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	fs.String("pin", "", "pin a sender's Ed25519 signing key")
	if err := fs.Set("pin", value); err != nil {
		t.Fatalf("set pin: %v", err)
	}
	return pinsFromFlags(fs)
}

// armThroughShippedPath builds a real receive codec and arms it exactly as
// armPins does, reporting the error armPins would turn into a fatal.
func armThroughShippedPath(t *testing.T, pin string) error {
	t.Helper()
	kp, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sc, err := secure.NewRecvCodec(whisper.CanonicalCodec{}, kp.Priv)
	if err != nil {
		t.Fatalf("NewRecvCodec: %v", err)
	}
	return sc.Pin([]byte(pin))
}

// ------------------------------------------------------------------ guards --

// TestPinFlagKeepsARawKeyIntact is the defect itself: a raw 32-byte key that
// merely BEGINS or ENDS with a whitespace byte must survive the flag layer.
func TestPinFlagKeepsARawKeyIntact(t *testing.T) {
	cases := []struct {
		name  string
		first byte
		last  byte
	}{
		{"space_at_both_edges", 0x20, 0x20},
		{"tab_and_carriage_return", 0x09, 0x0d},
		{"newline_and_space", 0x0a, 0x20},
		{"vertical_tab_and_form_feed", 0x0b, 0x0c},
		{"leading_space_only", 0x20, 0x5a},
		{"trailing_space_only", 0x5a, 0x20},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key := rawKeyWithWhitespaceEdges(c.first, c.last)
			got := pinsThroughShippedReader(t, string(key))
			if len(got) != 1 {
				t.Fatalf("pinsFromFlags returned %d value(s) %q, want exactly 1",
					len(got), got)
			}
			if len(got[0]) != 32 {
				t.Fatalf("a 32-byte raw pin was %d bytes after the flag layer "+
					"(first=0x%02x last=0x%02x): the flag layer trimmed a BINARY "+
					"key before canonicalPin's raw-byte check could run",
					len(got[0]), c.first, c.last)
			}
			if err := armThroughShippedPath(t, got[0]); err != nil {
				t.Fatalf("arming a real 32-byte raw pin failed: %v", err)
			}
		})
	}
}

// TestPinFlagKeepsARawKeyIntact_PlainStringFlag covers the second registration
// shape, which reads the value through f.Value.String() rather than String().
func TestPinFlagKeepsARawKeyIntact_PlainStringFlag(t *testing.T) {
	key := rawKeyWithWhitespaceEdges(0x20, 0x20)
	got := pinsThroughPlainStringFlag(t, string(key))
	if len(got) != 1 {
		t.Fatalf("pinsFromFlags returned %d value(s), want exactly 1", len(got))
	}
	if len(got[0]) != 32 {
		t.Fatalf("a plain-string -pin carrying a raw 32-byte key was %d bytes "+
			"after pinsFromFlags", len(got[0]))
	}
}

// ---------------------------------------------------------------- controls --
// These must pass on BOTH trees. They bound the guards above: a "fix" that
// stopped trimming AT ALL would break the documented leniency, and one that
// normalised the key would break the pinned-sender contract.

// TestControlHexPinWithStraySpacesIsStillForgiven keeps the reason the trim
// exists. docs/SENDER_AUTH.md tells a user to copy a hex key, and stray spaces
// around it must still work.
func TestControlHexPinWithStraySpacesIsStillForgiven(t *testing.T) {
	kp, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sigPub, err := secure.SigPubOf(kp.Priv)
	if err != nil {
		t.Fatalf("SigPubOf: %v", err)
	}
	hexKey := hexOf(sigPub)
	for _, shape := range []string{
		"  " + hexKey + "  ",
		"\t" + hexKey + "\n",
		" " + hexKey,
		hexKey + " ",
	} {
		got := pinsThroughShippedReader(t, shape)
		if len(got) != 1 {
			t.Fatalf("pinsFromFlags(%q) returned %d value(s), want 1", shape, len(got))
		}
		if got[0] != hexKey {
			t.Fatalf("a hex pin pasted with stray spaces came back as %q, want %q",
				got[0], hexKey)
		}
		if err := armThroughShippedPath(t, got[0]); err != nil {
			t.Fatalf("a hex pin with stray spaces was refused: %v", err)
		}
	}
}

// TestControlACommaSeparatedPinListStillWorks keeps the documented multi-pin
// form working, so the fix cannot be "stop splitting".
func TestControlACommaSeparatedPinListStillWorks(t *testing.T) {
	a, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	b, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	as, err := secure.SigPubOf(a.Priv)
	if err != nil {
		t.Fatalf("SigPubOf: %v", err)
	}
	bs, err := secure.SigPubOf(b.Priv)
	if err != nil {
		t.Fatalf("SigPubOf: %v", err)
	}
	value := hexOf(as) + ", " + hexOf(bs)
	got := pinsThroughShippedReader(t, value)
	if len(got) != 2 {
		t.Fatalf("a comma-separated -pin list of 2 keys returned %d value(s) %q",
			len(got), got)
	}
	for _, g := range got {
		if err := armThroughShippedPath(t, g); err != nil {
			t.Fatalf("arming %q from a comma-separated list failed: %v", g, err)
		}
	}
}

// TestControlAGenuinelyShortPinIsStillRefused keeps the guard from being
// satisfied by "accept anything": 31 bytes is not a key.
func TestControlAGenuinelyShortPinIsStillRefused(t *testing.T) {
	short := make([]byte, 31)
	for i := range short {
		short[i] = 0x41
	}
	got := pinsThroughShippedReader(t, string(short))
	if len(got) != 1 {
		t.Fatalf("pinsFromFlags returned %d value(s), want 1", len(got))
	}
	if err := armThroughShippedPath(t, got[0]); err == nil {
		t.Fatal("a 31-byte value was accepted as a sender key")
	}
}
