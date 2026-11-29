package channel

import (
	"testing"
	"time"
)

// WHY THIS FILE EXISTS
//
// MaxLines carried two contradictory statements of its own contract. The field
// said one thing:
//
//	MaxLines int // per-channel ring cap (0 = unbounded)
//
// and four lines below, the convention every other cap in the struct uses:
//
//	// DoS caps (0 = default, negative = unlimited):
//
// NewBox honoured neither. It coerced EVERY value at or below zero to 2000:
//
//	if cfg.MaxLines <= 0 {
//		cfg.MaxLines = 2000
//	}
//
// so an operator who asked for an unbounded room got a silent 2000-line cap,
// and no surface — not the box, not LoadReport, not a log line — said which
// value had actually been applied. MEASURED 2026-11-28 on this tree, 2005 posts
// into one room with LineTTL an hour:
//
//	configured=-1    applied=2000    kept=2000
//	configured=-100  applied=2000    kept=2000
//
// The ring check in Post and the ring cap in the load path both already read
// `> 0` before capping, so both implement negative-is-unlimited correctly. The
// normalizer was the single place that erased the request — which is why the
// fix is three lines there and nowhere else.
//
// This is audit M3's shape one layer down: the cap was documented as a bound
// the operator controls, and the code turned it into a bound the operator could
// not express.

// preFixMaxLines is NewBox's normalization as it stood before the fix,
// reproduced exactly: every value at or below zero became 2000, so no
// configuration could request an unbounded room.
//
// This is the negative control. It runs on THIS tree in the same binary as the
// fixed code, so the contrast below is measured twice in one test run rather
// than against a checked-out older commit.
func preFixMaxLines(v int) int {
	if v <= 0 {
		return 2000
	}
	return v
}

// fillRoom posts n lines into one room and returns what the box still holds.
func fillRoom(t *testing.T, b *Box, n int) []Line {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := b.Post("room", "s", false, []byte("line")); err != nil {
			t.Fatalf("post %d: %v", i, err)
		}
	}
	return b.Poll("room", 0)
}

// ---- the defect: the pre-fix normalizer cannot express "unbounded" ----

func TestPreFixNormalizerCoercesUnboundedTo2000(t *testing.T) {
	// The control. This arm PASSES when the old body coerces, which is what
	// makes the guards below meaningful: if the old normalization ever stopped
	// coercing, this file would no longer be describing the defect it fixes.
	for _, requested := range []int{-1, -100, -1 << 20} {
		if got := preFixMaxLines(requested); got != 2000 {
			t.Fatalf("pre-fix normalization of %d produced %d, want 2000: the "+
				"control no longer reproduces the defect", requested, got)
		}
	}
	// The value the field's own comment named as "unbounded" was coerced too,
	// which is why both statements in the struct were wrong in different ways.
	if got := preFixMaxLines(0); got != 2000 {
		t.Fatalf("pre-fix normalization of 0 produced %d, want 2000", got)
	}
}

// ---- the guard: a negative cap is applied as unlimited ----

func TestNegativeMaxLinesIsAppliedAsUnlimited(t *testing.T) {
	for _, requested := range []int{-1, -100} {
		b := newTestBox(t, BoxConfig{LineTTL: time.Hour, MaxLines: requested})

		if b.cfg.MaxLines != requested {
			t.Fatalf("MaxLines=%d was normalized to %d: a negative cap is the "+
				"documented way to ask for an unbounded room (audit M3)",
				requested, b.cfg.MaxLines)
		}
		if preFixMaxLines(requested) == b.cfg.MaxLines {
			t.Fatalf("MaxLines=%d applied %d, which is what the pre-fix "+
				"normalizer produced: the fix and the defect are indistinguishable "+
				"for this value", requested, b.cfg.MaxLines)
		}

		lines := fillRoom(t, b, 2005)
		if len(lines) != 2005 {
			t.Fatalf("MaxLines=%d kept %d of 2005 lines; the requested cap was "+
				"unbounded, so nothing may have been dropped", requested, len(lines))
		}
		// The lines must be the newest 2005, in order, not a truncated prefix:
		// an unbounded ring that lost the NEWEST lines would be a different bug
		// wearing the same numbers.
		if lines[0].Seq != 1 || lines[len(lines)-1].Seq != 2005 {
			t.Fatalf("MaxLines=%d kept seq %d..%d, want 1..2005", requested,
				lines[0].Seq, lines[len(lines)-1].Seq)
		}
	}
}

// ---- counter-arms: the caps that must keep capping ----

func TestPositiveMaxLinesStillCapsAndKeepsTheNewest(t *testing.T) {
	b := newTestBox(t, BoxConfig{LineTTL: time.Hour, MaxLines: 5})
	if b.cfg.MaxLines != 5 {
		t.Fatalf("MaxLines=5 applied %d", b.cfg.MaxLines)
	}
	lines := fillRoom(t, b, 50)
	if len(lines) != 5 {
		t.Fatalf("MaxLines=5 kept %d lines, want 5", len(lines))
	}
	if lines[0].Seq != 46 || lines[4].Seq != 50 {
		t.Fatalf("MaxLines=5 kept seq %d..%d, want 46..50: the ring must drop "+
			"the OLDEST lines", lines[0].Seq, lines[4].Seq)
	}
}

func TestZeroMaxLinesMeansTheDefaultAndSaysSo(t *testing.T) {
	// 0 keeps its old meaning — use the shipped default — so every zero-value
	// BoxConfig in the tree behaves exactly as before. The default now has a
	// name, so a caller can read what it is instead of inferring 2000.
	b := newTestBox(t, BoxConfig{LineTTL: time.Hour})
	if b.cfg.MaxLines != DefaultMaxLines {
		t.Fatalf("zero-value MaxLines applied %d, want DefaultMaxLines (%d)",
			b.cfg.MaxLines, DefaultMaxLines)
	}
	if got := len(fillRoom(t, b, 2005)); got != DefaultMaxLines {
		t.Fatalf("zero-value MaxLines kept %d lines, want %d", got,
			DefaultMaxLines)
	}
}

func TestNegativeCapsOnOtherFieldsKeepTheirMeaning(t *testing.T) {
	// The neighboring convention is untouched: this fix aligns MaxLines with it
	// rather than redefining it. A box with every other cap unlimited and a
	// bounded line ring keeps both behaviors at once.
	b := newTestBox(t, BoxConfig{LineTTL: time.Hour, MaxLines: 4,
		MaxRooms: -1, MaxPresence: -1, MaxDataLen: -1,
		MaxSenderLen: -1, MaxAddrLen: -1, MaxNameLen: -1, MaxPollBytes: -1})

	for i := 0; i < 10; i++ {
		// Long names and payloads are allowed because those caps are unlimited.
		ch := "channel-" + string(rune('a'+i))
		if _, err := b.Post(ch, "s", false, []byte("payload far longer than any default")); err != nil {
			t.Fatalf("unlimited MaxDataLen refused a payload: %v", err)
		}
	}
	// The ring cap is per-channel, so exercise it on ONE channel: ten posts in,
	// four kept. Polling a channel that received a single post would assert the
	// per-channel rule with the wrong arithmetic (measured: it read 1 of 10).
	for i := 0; i < 10; i++ {
		if _, err := b.Post("ring", "s", false, []byte("x")); err != nil {
			t.Fatalf("post %d into the capped channel: %v", i, err)
		}
	}
	if lines := b.Poll("ring", 0); len(lines) != 4 {
		t.Fatalf("MaxLines=4 kept %d of 10 lines on one channel beside unlimited "+
			"neighbors", len(lines))
	}
	// And the other channels still hold their single line: the per-channel cap
	// must not have been applied across channels.
	if lines := b.Poll("channel-a", 0); len(lines) != 1 {
		t.Fatalf("an uncapped channel holds %d lines, want its 1 post", len(lines))
	}
}
