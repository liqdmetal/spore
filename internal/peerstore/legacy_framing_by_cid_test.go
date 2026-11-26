package peerstore

// WHY THIS FILE EXISTS
//
// ROADMAP-PRODUCTION.md P0-2 (audit H4) says: "verify framing by CID, not by
// content sniffing." That rule was applied to the status-byte classifier and
// then violated one layer down, in the legacy fallback.
//
// classifyWithLegacyFallback served two framings on one wire: a new server
// replies 0x00||body, an old one replies the raw body with no status byte. It
// chose between them by looking at payload[0]. A raw legacy body whose first
// byte happened to be 0x00 or 0x01 was therefore routed into classify(), which
// consumed that byte as a status code and then hashed the REMAINDER against the
// CID of the WHOLE body. The hash can never match, so a perfectly valid body
// was refused with "body sha256 != cid" -- refused, that is, for the value of
// its first byte.
//
// This is not hypothetical. These are ciphertext bodies: every byte value occurs
// with probability 1/256 in any real body, so ~0.8% of legacy bodies were
// unfetchable. It is also invisible from the outside, because the error names
// the CID and not the cause.
//
// The fix tests the raw-body match FIRST. The two branches can only both match
// on a sha256 collision, so the order costs nothing and replaces a guess about
// the payload with a check against the pointer.

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

// legacyBodyStartingWith returns a body of the requested length whose FIRST
// byte is first. The rest is deterministic filler, so a failure is reproducible.
func legacyBodyStartingWith(first byte, n int) []byte {
	body := make([]byte, n)
	for i := range body {
		body[i] = byte(i*7 + 3)
	}
	body[0] = first
	return body
}

// TestLegacyBodyBeginningWithStatusByteIsFetched is the guard. It fails on the
// pre-fix tree for every subtest: each body below is a valid raw legacy body
// that the content-sniff routed into the status-byte classifier.
func TestLegacyBodyBeginningWithStatusByteIsFetched(t *testing.T) {
	// 0x00 and 0x01 are the two values the sniffer treated as status bytes.
	// 0x02 and 0x41 ('A') are controls that were always safe -- they must keep
	// working, so a "fix" that broke everything cannot pass this test.
	cases := []struct {
		name  string
		first byte
		guard bool
	}{
		{"first byte 0x00 (status OK)", 0x00, true},
		{"first byte 0x01 (status error)", 0x01, true},
		{"first byte 0x02 (never a status byte)", 0x02, false},
		{"first byte 'A'", 'A', false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := legacyBodyStartingWith(tc.first, 64)
			cid := sha256.Sum256(body)

			got, err := classifyWithLegacyFallback(body, cid)
			if err != nil {
				if tc.guard {
					t.Fatalf("a valid legacy body beginning with 0x%02x was refused: %v\n"+
						"the framing was chosen from payload[0] instead of verified against the CID "+
						"(ROADMAP-PRODUCTION P0-2 / audit H4)", tc.first, err)
				}
				t.Fatalf("body beginning with 0x%02x was refused: %v", tc.first, err)
			}
			if !bytes.Equal(got, body) {
				if tc.guard {
					t.Fatalf("a valid legacy body beginning with 0x%02x was ALTERED: "+
						"got %d bytes, want %d -- the first byte was consumed as a status code",
						tc.first, len(got), len(body))
				}
				t.Fatalf("body beginning with 0x%02x was altered", tc.first)
			}
		})
	}
}

// TestStatusByteFrameStillClassifies pins the OTHER branch, so the reordering
// did not neuter it. A real new-style frame (0x00||body) must still be
// unwrapped and its body must still be the thing that hashes to the CID.
func TestStatusByteFrameStillClassifies(t *testing.T) {
	body := legacyBodyStartingWith(0xAB, 64)
	cid := sha256.Sum256(body)

	got, err := classifyWithLegacyFallback(append([]byte{0x00}, body...), cid)
	if err != nil {
		t.Fatalf("a status-byte frame was refused after the reordering: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("status-byte frame unwrapped to the wrong body: got %d bytes, want %d",
			len(got), len(body))
	}
}

// TestLegacyFallbackStillRefusesGarbage is the content-addressing guard: a body
// that does not hash to the requested CID must still be refused, whatever its
// first byte is. Without this arm, "accept everything" would pass the tests
// above.
func TestLegacyFallbackStillRefusesGarbage(t *testing.T) {
	for _, first := range []byte{0x00, 0x01, 0x02, 0x41} {
		body := legacyBodyStartingWith(first, 64)
		wrongCID := sha256.Sum256(append(body, 0xFF))

		if _, err := classifyWithLegacyFallback(body, wrongCID); err == nil {
			t.Fatalf("a body beginning with 0x%02x was accepted against a CID it does not hash to "+
				" -- content addressing is gone", first)
		}
	}
}

// TestStatusErrorFrameStillSurfaces is the error-path control: a 0x01 frame
// naming 404 must still map to the store sentinel rather than being treated as
// a body. The 0x01-first-byte guard below would otherwise be satisfiable by
// making every 0x01 payload a body.
func TestStatusErrorFrameStillSurfaces(t *testing.T) {
	frame := append([]byte{0x01}, []byte("404 not found")...)
	// The CID is irrelevant on the error path, but it must not be a CID that
	// the whole frame happens to hash to.
	_, err := classifyWithLegacyFallback(frame, sha256.Sum256([]byte("some other body")))
	if err == nil {
		t.Fatal("a 0x01 error frame was accepted as a body")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("not found")) {
		t.Fatalf("a 404 frame stopped naming not-found: %v", err)
	}
}
