package main

// THE ARMED ANNOUNCEMENT PUBLISHED THE NUMBER OF ARGUMENTS, NOT THE NUMBER OF
// KEYS IT ARMED.
//
// Both mailboxes announce the size of the accept list the operator is trusting:
//
//      sender pin list: ARMED -- %d key(s) ... ; mail signed by any other key
//      will not decode
//
// That sentence is the ONLY evidence the operator has that enforcement is on and
// how many identities it covers, so its number has to be the accept list. It was
// len(pins) — the arguments handed in.
//
// secure.Codec.Pin() writes into a map keyed by the CANONICAL lowercase-hex form
// of the key, so two spellings of one key collapse to ONE entry. An operator who
// pinned Alice from `msg keygen` and then pasted the same line again, or whose
// script merged -pin flags with pins.json, holds an accept list of one key while
// the mailbox announced:
//
//      MEASURED 2026-12-15 at b49ec2d, driving the shipping armPins:
//        one key, hex                  args=1 announced="1 key(s)"
//        same key twice, both hex      args=2 announced="2 key(s)"   <- one key armed
//        same key as hex AND raw       args=2 announced="2 key(s)"   <- one key armed
//        two distinct keys             args=2 announced="2 key(s)"
//
// The first three rows are indistinguishable from the fourth in the printed
// number, so the figure could not be checked against pins.json or against what
// the codec actually enforces — which is exactly what the existing
// TestArmedMailboxStatesItsKeyCount arm was written to make possible ("kept the
// report measurable rather than merely different"). It measurably was not.
//
// This is the lane's standing class on the pin axis: a figure with no
// denominator, published as a count of the thing it was NOT counting. The
// remedy is the same as everywhere else — publish the population ENFORCED, from
// the structure that enforces it (Codec.PinnedKeyCount), or for a description
// path that builds no codec, from the same canonicalization (CanonicalPinKeys).

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

const (
	probeKeyAHex = "1111111111111111111111111111111111111111111111111111111111111111"
	probeKeyBHex = "2222222222222222222222222222222222222222222222222222222222222222"
)

// probeKeyARaw is key A as the 32 raw bytes a Go caller holds. Same identity,
// different spelling — the shape canonicalPin exists to collapse.
var probeKeyARaw = bytes.Repeat([]byte{0x11}, 32)

// armedLog runs the SHIPPING armPins over a real codec and returns both the log
// it emitted and the accept-list size the codec ended up with, so an arm can
// compare the announcement against the structure rather than against a guess.
func armedLog(t *testing.T, pins []string) (string, int) {
	t.Helper()
	sc, err := secure.NewRecvCodec(whisper.CanonicalCodec{}, bytes.Repeat([]byte{0x33}, 32))
	if err != nil {
		t.Fatalf("build recv codec: %v", err)
	}
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	func() {
		defer log.SetOutput(prev)
		armPins(sc, pins, "probe", pinSources{flags: true})
	}()
	return buf.String(), sc.PinnedKeyCount()
}

// TestArmedAnnouncementCountsKeysNotArguments is the pin.
func TestArmedAnnouncementCountsKeysNotArguments(t *testing.T) {
	cases := []struct {
		name string
		pins []string
		want int
	}{
		// The three defect cases: one identity, several arguments.
		{"same hex key twice", []string{probeKeyAHex, probeKeyAHex}, 1},
		{"same key as hex and raw bytes", []string{probeKeyAHex, string(probeKeyARaw)}, 1},
		{"same key three times", []string{probeKeyAHex, probeKeyAHex, probeKeyAHex}, 1},
		// The non-vacuity cases: the count must still MOVE when the population
		// really is two.
		{"two distinct keys", []string{probeKeyAHex, probeKeyBHex}, 2},
		{"one key", []string{probeKeyAHex}, 1},
	}

	for _, c := range cases {
		out, enforced := armedLog(t, c.pins)
		if !strings.Contains(out, "ARMED") {
			t.Fatalf("%s: an armed pin must announce ARMED. log=%q", c.name, out)
		}
		want := "— " + itoa(c.want) + " key(s)"
		if !strings.Contains(out, want) {
			t.Errorf("%s: the announcement did not state the enforced key count. "+
				"want substring %q, log=%q", c.name, want, out)
		}
		// The announcement and the structure must agree, by value.
		if c.want != enforced {
			t.Fatalf("%s: fixture is wrong — asked for %d key(s), codec armed %d",
				c.name, c.want, enforced)
		}
	}
}

// TestArmedAnnouncementNeverOverstatesTheAcceptList is the by-value half: the
// announced number must equal Codec.PinnedKeyCount for every one of those
// argument lists, whatever it is.
func TestArmedAnnouncementNeverOverstatesTheAcceptList(t *testing.T) {
	lists := [][]string{
		{probeKeyAHex, probeKeyAHex},
		{probeKeyAHex, string(probeKeyARaw)},
		{probeKeyAHex, probeKeyBHex},
		{probeKeyAHex},
	}
	for _, pins := range lists {
		out, enforced := armedLog(t, pins)
		if !strings.Contains(out, "— "+itoa(enforced)+" key(s)") {
			t.Errorf("args=%d armed=%d: announcement does not state the accept "+
				"list size. log=%q", len(pins), enforced, out)
		}
	}
}

// TestPinFileArmCountUsesTheSameCanonicalization covers the DESCRIPTION path,
// reportArmState, which reads pins.json without building a codec. It must not
// disagree with the codec either.
func TestPinFileArmCountUsesTheSameCanonicalization(t *testing.T) {
	writePins := func(t *testing.T, pins []string) string {
		t.Helper()
		dir := t.TempDir()
		body, err := json.Marshal(map[string][]string{"pins": pins})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, mailboxPinsFile), body, 0o600); err != nil {
			t.Fatalf("write pins: %v", err)
		}
		return dir
	}

	// A file that lists ONE identity twice.
	dir := writePins(t, []string{probeKeyAHex, probeKeyAHex})
	out := captureStdout(func() { reportArmState(dir) })
	if !strings.Contains(out, "ARMED") {
		t.Fatalf("an armed pins.json did not render ARMED: %q", out)
	}
	if !strings.Contains(out, "1 key(s)") {
		t.Errorf("pins.json listing one identity twice was reported as more than "+
			"one key, so the count cannot be checked against the file: %q", out)
	}
	if strings.Contains(out, "2 key(s)") {
		t.Errorf("pins.json listing one identity twice announced 2 key(s) over an "+
			"accept list of 1: %q", out)
	}

	// The control that keeps the arm non-vacuous: two real keys still print 2.
	dir = writePins(t, []string{probeKeyAHex, probeKeyBHex})
	out = captureStdout(func() { reportArmState(dir) })
	if !strings.Contains(out, "2 key(s)") {
		t.Errorf("two distinct keys in pins.json did not state 2 key(s): %q", out)
	}
}

// TestCanonicalPinKeysCollapsesSpellings pins the helper directly, including
// that it refuses exactly what Pin refuses rather than quietly dropping it.
func TestCanonicalPinKeysCollapsesSpellings(t *testing.T) {
	got, err := secure.CanonicalPinKeys([]string{probeKeyAHex, probeKeyBHex, probeKeyAHex})
	if err != nil {
		t.Fatalf("CanonicalPinKeys: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("three pins naming two keys canonicalized to %d: %v", len(got), got)
	}
	if got[0] != probeKeyAHex || got[1] != probeKeyBHex {
		t.Fatalf("canonicalization did not preserve first-seen order: %v", got)
	}

	raw, err := secure.CanonicalPinKeys([]string{string(probeKeyARaw)})
	if err != nil {
		t.Fatalf("CanonicalPinKeys(raw): %v", err)
	}
	if len(raw) != 1 || raw[0] != probeKeyAHex {
		t.Fatalf("raw 32-byte key did not canonicalize to its hex form: %v", raw)
	}

	// A malformed pin must be REFUSED, not silently dropped: dropping would let
	// a typo shrink the accept list while the operator believes it armed.
	if _, err := secure.CanonicalPinKeys([]string{"not-a-key"}); err == nil {
		t.Fatalf("CanonicalPinKeys accepted a value that is not a sender key")
	}
}

// TestNoAnnouncementPublishesLenPins is the census. The behavioural arms above
// cover the two sites that publish a count today; this catches a THIRD being
// added later by someone copying the old shape.
func TestNoAnnouncementPublishesLenPins(t *testing.T) {
	for _, path := range []string{"mailboxcmd.go", "main.go"} {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		text := string(src)
		for _, banned := range []string{
			"where, len(pins))",
			"len(pins), mailboxPinsFile)",
			"where, len(pins))",
		} {
			if strings.Contains(text, banned) {
				t.Errorf("%s publishes len(pins) as the armed key count (%q); "+
					"ask the codec instead", path, banned)
			}
		}
	}
}

// --- helpers -------------------------------------------------------------
// itoa and captureStdout already exist in this package (retention_census_test.go
// and stripecmd_test.go). Reusing them rather than redeclaring keeps one
// definition of each; the first run of this file failed to build on exactly that
// collision, which is a control that measures nothing.
