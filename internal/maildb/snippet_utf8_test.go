package maildb

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// ---------------------------------------------------------------------------
// Roadmap P0-5 / T4: the local store keeps DECRYPTED snippets, so a snippet it
// corrupts is the user's own mail damaged on their own disk.
//
// Both caps in this package were byte slices:
//
//	maildb.go:270          if len(snippet) > 120 { snippet = snippet[:120] }
//	inverted_index.go:60   if len(snippet) > maxSnippetLen { snippet = snippet[:maxSnippetLen] }
//
// MEASURED 2026-11-29 against the tree before this fix, both cases built and run:
//
//	119 ASCII bytes + "é"   (121 B) -> [:120] validUTF8=false, stored "...\ufffd"
//	118 ASCII bytes + "😀"  (122 B) -> [:120] validUTF8=false, stored "...\ufffd\ufffd"
//
// json.Marshal then writes U+FFFD, so the damage is not transient: it round-trips
// through the store and reads back as if the sender had typed a replacement
// character. A cut rune is silent — nothing errors, nothing warns.
//
// What the guards must drive is the CONSEQUENCE (what is stored and searchable),
// not the helper: a test calling truncateUTF8 directly would fail on the pre-fix
// tree by compile error and would bound nothing.
//
// SCOPE NOTE ON THE 512-BYTE SITE. RecordMessage caps at 120 bytes BEFORE
// handing the snippet to the index, and every re-index path (Open, Purge) reads
// back those same <=120-byte snippets. So today the 512-byte cap in
// inverted_index.go is NOT reachable from production — the same defect sits one
// function away, in exported API, and becomes live the moment the store cap
// rises. The first version of this file tried to exercise it through
// RecordMessage, and the NEGATIVE CONTROL exposed that: those arms PASSED on the
// pre-fix tree, proving they never reached the site. They now drive
// InvertedIndex.Add directly, and say so.
// ---------------------------------------------------------------------------

// multibyteAt cuts so that byte offset n falls INSIDE a 2-byte rune: an ASCII
// prefix of n-1 bytes puts the rune's first byte at n-1 and its second at n, so
// any byte-indexed [:n] splits it.
func multibyteAt(n int) string {
	return strings.Repeat("a", n-1) + "é"
}

// emojiAt places a 4-byte rune so byte offset n lands inside it.
func emojiAt(n int) string {
	return strings.Repeat("a", n-2) + "😀"
}

func recordingDB(t *testing.T) *MailDB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "mail.json"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// TestStoredSnippetIsValidUTF8WhenTheCapSplitsARune is the core guard, and it is
// PRODUCTION-REACHABLE: RecordMessage's own 120-byte cap is the site under test.
func TestStoredSnippetIsValidUTF8WhenTheCapSplitsARune(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string
	}{
		{"2-byte rune at the 120-byte cap", multibyteAt(120)},
		{"4-byte rune at the 120-byte cap", emojiAt(120)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Anti-vacuity: the rune must actually straddle the cap, or this arm
			// proves nothing about a split.
			if !utf8.ValidString(tc.text) {
				t.Fatalf("fixture is not valid UTF-8 to begin with: %q", tc.text)
			}
			if len(tc.text) <= 120 {
				t.Fatalf("fixture does not exceed the 120-byte cap (len=%d)", len(tc.text))
			}

			db := recordingDB(t)
			if err := db.RecordMessage("sess", "peer", "tx1", time.Now(), []byte(tc.text)); err != nil {
				t.Fatal(err)
			}

			got := db.Messages()
			if len(got) != 1 {
				t.Fatalf("expected 1 stored message, got %d", len(got))
			}
			if !utf8.ValidString(got[0].Snippet) {
				t.Fatalf("stored snippet is not valid UTF-8 (a rune was split): %q", got[0].Snippet)
			}
			if strings.ContainsRune(got[0].Snippet, '\uFFFD') {
				t.Fatalf("stored snippet contains U+FFFD — corruption was written to disk: %q", got[0].Snippet)
			}
		})
	}
}

// TestStoredSnippetSurvivesAReopen is the same consequence one step further out:
// the damage has to survive the JSON round-trip, so prove it is absent AFTER a
// reopen, which is what a user sees tomorrow.
func TestStoredSnippetSurvivesAReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mail.json")
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RecordMessage("sess", "peer", "tx1", time.Now(), []byte(multibyteAt(120))); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := reopened.Messages()
	if len(got) != 1 {
		t.Fatalf("expected 1 message after reopen, got %d", len(got))
	}
	if !utf8.ValidString(got[0].Snippet) || strings.ContainsRune(got[0].Snippet, '\uFFFD') {
		t.Fatalf("reopened snippet is corrupt: %q", got[0].Snippet)
	}
}

// TestTheIndexDoesNotIndexAHalfRuneAtItsOwnCap drives InvertedIndex.Add at its
// OWN 512-byte cap. This is deliberately NOT reached through RecordMessage: the
// 120-byte store cap means production never hands the index more than 120 bytes
// today, so routing this through RecordMessage would test nothing (and did — it
// passed on the pre-fix tree before this correction).
//
// The consequence is read through the same surface a user hits: search. A half
// rune stored by the index matches a query for U+FFFD that nobody sent.
func TestTheIndexDoesNotIndexAHalfRuneAtItsOwnCap(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string
	}{
		{"2-byte rune at the 512-byte index cap", multibyteAt(maxSnippetLen)},
		{"4-byte rune at the 512-byte index cap", emojiAt(maxSnippetLen)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !utf8.ValidString(tc.text) {
				t.Fatalf("fixture is not valid UTF-8 to begin with: %q", tc.text)
			}
			if len(tc.text) <= maxSnippetLen {
				t.Fatalf("fixture does not exceed the %d-byte index cap (len=%d)",
					maxSnippetLen, len(tc.text))
			}

			db := recordingDB(t)
			db.idx.Add("tx1", "peer", time.Now().Unix(), tc.text)

			// Read the stored index field, NOT through Search. MEASURED
			// 2026-11-29: the first version of this arm asserted Search for U+FFFD
			// returned nothing and the NEGATIVE CONTROL showed it PASSING on the
			// pre-fix tree, so it bounded nothing. tokenize uses [^\s]+, so the half
			// rune lives inside one long whitespace-free token and a whole-token
			// lookup can never surface it. idx.snip is the field Highlight renders,
			// so that is the surface a corrupt snippet actually reaches a user on.
			idx := db.idx
			idx.mu.RLock()
			defer idx.mu.RUnlock()
			if len(idx.snip) != 1 {
				t.Fatalf("expected 1 indexed snippet, got %d", len(idx.snip))
			}
			stored := idx.snip[0]
			if !utf8.ValidString(stored) {
				t.Fatalf("indexed snippet is not valid UTF-8 (a rune was split): %q", stored)
			}
			if strings.ContainsRune(stored, '�') {
				t.Fatalf("indexed snippet contains U+FFFD -- the half rune was stored: %q", stored)
			}
		})
	}
}

// TestATruncatedSnippetKeepsAWholePrefix is the CONTROL and it must pass on BOTH
// trees: the cap still bounds the store, and what is kept is a genuine prefix of
// what was sent. Without it, a "fix" that dropped the snippet entirely, or one
// that stored the whole unbounded body, would satisfy the guards above.
func TestATruncatedSnippetKeepsAWholePrefix(t *testing.T) {
	db := recordingDB(t)
	text := multibyteAt(400)
	if len(text) <= 120 {
		t.Fatalf("control fixture does not exceed the cap (len=%d)", len(text))
	}
	if err := db.RecordMessage("sess", "peer", "tx1", time.Now(), []byte(text)); err != nil {
		t.Fatal(err)
	}
	got := db.Messages()
	if len(got) != 1 {
		t.Fatalf("expected 1 message, got %d", len(got))
	}
	snip := got[0].Snippet
	if len(snip) > 120 {
		t.Fatalf("snippet grew past its 120-byte budget: %d bytes", len(snip))
	}
	if snip == "" {
		t.Fatal("snippet is empty; the cap must bound, not discard")
	}
	if !strings.HasPrefix(text, snip) {
		t.Fatalf("stored snippet is not a prefix of the message: %q", snip)
	}
}

// TestAShortSnippetIsStoredVerbatim is the second CONTROL: below the cap nothing
// is touched, so the fix cannot be passing by rewriting every snippet.
func TestAShortSnippetIsStoredVerbatim(t *testing.T) {
	for _, text := range []string{"hello", "héllo", "😀 hi", ""} {
		db := recordingDB(t)
		if err := db.RecordMessage("sess", "peer", "tx1", time.Now(), []byte(text)); err != nil {
			t.Fatal(err)
		}
		got := db.Messages()
		if len(got) != 1 {
			t.Fatalf("expected 1 message for %q, got %d", text, len(got))
		}
		if got[0].Snippet != text {
			t.Fatalf("short snippet was rewritten: sent %q, stored %q", text, got[0].Snippet)
		}
	}
}
