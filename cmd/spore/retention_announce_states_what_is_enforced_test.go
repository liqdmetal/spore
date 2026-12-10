package main

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/channel"
)

// A retention surface must state the policy it ENFORCES, not the one requested.
//
// WHY THIS EXISTS
// ---------------
// MEASURED 2026-12-10 on DESKTOP-V52NF2O by driving channel.NewBox directly,
// one variable, four values:
//
//	requested=0s        enforced(b.cfg)=15m0s        coerced
//	requested=-1h0m0s   enforced(b.cfg)=15m0s        coerced
//	requested=15m0s     enforced(b.cfg)=15m0s        (honoured)
//	requested=168h0m0s  enforced(b.cfg)=168h0m0s     (honoured)
//
// NewBox replaces any LineTTL <= 0 with 15 minutes and any PresenceTTL <= 0
// with 1 minute, so "never rot" is NOT expressible on the channel surface. The
// same-looking mailbox flag `-log-ttl` DOES accept 0 as "keep for ever", which
// makes the silent coercion dangerous rather than merely surprising: an
// operator who learns the mailbox convention applies it here and gets the
// opposite of what they asked for.
//
// Both announce lines printed the REQUESTED value:
//
//	log.Printf("channel box on %s (lines rot after %s; presence %s)",
//		*listen, *linettl, *presencettl)
//
// so `spore channel -linettl 0` announced "lines rot after 0s" while the box
// rotted lines after 15 minutes -- a retention surface stating a policy that is
// not in force, on the one feature whose whole claim is that lines compost on a
// stated schedule (roadmap P0-5, audit H5).
//
// WHICH DIRECTION IS DANGEROUS. "lines rot after 0s" reads as "keep nothing";
// the box kept for 15 minutes, so the announcement UNDERSTATED retention. The
// operator who passes a negative meaning "keep for ever" is told "0s"/"-1h0m0s"
// and has their lines destroyed at 15 minutes -- that direction loses data.
//
// PINNED HERE
//   1. The box reports the TTL it will enforce, and that is the coerced value
//      for every non-positive request.
//   2. A request that was HONOURED renders verbatim, so every existing reader of
//      the announce line sees byte-identical output for the shipped defaults.
//   3. A request that was REFUSED names both numbers and says so -- a reader
//      must not have to diff two numbers to learn the knob did not do what it
//      says.
//   4. Two by-value controls on the pre-fix blobs: the pre-fix tree has no
//      accessor at all, and its announce expression is the raw requested value.

// PRE_FIX_BLOBS are cmd/spore/main.go and internal/channel/channel.go as they
// stood before this change, read with `git cat-file blob` so the control is
// re-verifiable by checkout rather than a pasted literal.
const (
	preFixMainBlob    = "1558bae89c69b55dc2073199055d702ccfebed23"
	preFixChannelBlob = "119be585ab38ab382a7f8d394ea2e3fab36954a3"
)

func catFileBlob(t *testing.T, sha string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repoRoot(t), "cat-file", "blob", sha).Output()
	if err != nil {
		t.Fatalf("git cat-file blob %s: %v", sha, err)
	}
	return string(out)
}

// --- 1. The box reports what it enforces --------------------------------

func TestTheBoxReportsTheRetentionItEnforces(t *testing.T) {
	for _, req := range []time.Duration{0, -time.Hour, -time.Nanosecond} {
		b := channel.NewBox(channel.BoxConfig{
			LineTTL: req, PresenceTTL: req, ReapEvery: time.Hour,
		})
		if got, want := b.LineRetention(), 15*time.Minute; got != want {
			t.Errorf("LineTTL %v: LineRetention() = %v, want %v (the coercion)", req, got, want)
		}
		if got, want := b.PresenceRetention(), time.Minute; got != want {
			t.Errorf("PresenceTTL %v: PresenceRetention() = %v, want %v", req, got, want)
		}
		b.Stop()
	}
}

func TestTheBoxReportsAHonouredRetentionUnchanged(t *testing.T) {
	for _, req := range []time.Duration{15 * time.Minute, 168 * time.Hour, time.Second} {
		b := channel.NewBox(channel.BoxConfig{
			LineTTL: req, PresenceTTL: req, ReapEvery: time.Hour,
		})
		if got := b.LineRetention(); got != req {
			t.Errorf("LineTTL %v: LineRetention() = %v, must be honoured verbatim", req, got)
		}
		b.Stop()
	}
}

// --- 2. An honoured request renders byte-identically ---------------------

func TestAnHonouredRetentionRendersVerbatim(t *testing.T) {
	for _, d := range []time.Duration{15 * time.Minute, 168 * time.Hour, time.Second} {
		if got, want := retentionInForce("linettl", d, d), d.String(); got != want {
			t.Errorf("honoured %v rendered %q, want %q", d, got, want)
		}
	}
}

// The shipped defaults must still print exactly what they printed before, so a
// log reader or a log-scraping test is unaffected. This is the arm that would
// catch the fix becoming a formatting change.
func TestTheShippedDefaultsAnnounceTheSameTextAsBefore(t *testing.T) {
	b := channel.NewBox(channel.BoxConfig{
		LineTTL: 168 * time.Hour, PresenceTTL: time.Minute, ReapEvery: time.Hour,
	})
	defer b.Stop()
	line := "channel box on :19192 (lines rot after " +
		retentionInForce("linettl", 168*time.Hour, b.LineRetention()) +
		"; presence " +
		retentionInForce("presencettl", time.Minute, b.PresenceRetention()) + ")"
	want := "channel box on :19192 (lines rot after 168h0m0s; presence 1m0s)"
	if line != want {
		t.Fatalf("shipped-default announce changed:\n got %q\nwant %q", line, want)
	}
}

// --- 3. A refused request names both numbers ----------------------------

func TestARefusedRetentionNamesBothNumbers(t *testing.T) {
	b := channel.NewBox(channel.BoxConfig{LineTTL: 0, ReapEvery: time.Hour})
	defer b.Stop()
	got := retentionInForce("linettl", 0, b.LineRetention())

	// The value in force must be in the message, and so must the refusal.
	if !strings.Contains(got, "15m0s") {
		t.Errorf("refused announce %q does not name the enforced 15m0s", got)
	}
	if !strings.Contains(got, "refused") {
		t.Errorf("refused announce %q does not say the request was refused", got)
	}
	// The word must NOT be "0s" as the whole rendering: that is the pre-fix bug.
	if strings.TrimSpace(got) == "0s" {
		t.Errorf("refused announce %q still reads as the requested value", got)
	}
	// It must name the flag, because the caller is the only thing that knows
	// which knob produced the value.
	if !strings.Contains(got, "linettl") {
		t.Errorf("refused announce %q does not name the flag", got)
	}
}

// A negative request is the dangerous direction: it means "keep for ever" on
// the mailbox surface and "15 minutes" here.
func TestANegativeRetentionIsRefusedLoudly(t *testing.T) {
	b := channel.NewBox(channel.BoxConfig{LineTTL: -time.Hour, ReapEvery: time.Hour})
	defer b.Stop()
	got := retentionInForce("linettl", -time.Hour, b.LineRetention())
	if !strings.Contains(got, "15m0s") || !strings.Contains(got, "refused") {
		t.Errorf("negative request announce %q must state the enforced 15m0s and the refusal", got)
	}
	if !strings.Contains(got, "-1h0m0s") {
		t.Errorf("negative request announce %q must name the requested -1h0m0s", got)
	}
}

// --- 4. By-value controls on the pre-fix blobs --------------------------

// The accessor did not exist. A control that cannot fail is not a control, so
// this asserts on the byte content of the blob it was taken from.
func TestControlThePreFixTreeHadNoRetentionAccessor(t *testing.T) {
	pre := catFileBlob(t, preFixChannelBlob)
	if strings.Contains(pre, "func (b *Box) LineRetention()") {
		t.Fatal("the pre-fix blob already had LineRetention, so this control proves nothing")
	}
	// And the coercion it could not report IS in the pre-fix blob, so the defect
	// existed there rather than being introduced by this fix.
	if !strings.Contains(pre, "cfg.LineTTL = 15 * time.Minute") {
		t.Fatal("the pre-fix blob does not coerce LineTTL, so the defect did not exist there")
	}
}

// The announce printed the requested value, and nothing connected it to the
// coerce-to-15-minutes path.
func TestControlThePreFixAnnouncePrintedTheRequestedValue(t *testing.T) {
	pre := catFileBlob(t, preFixMainBlob)
	want := `log.Printf("channel box on %s (lines rot after %s; presence %s)", *listen, *linettl, *presencettl)`
	if !strings.Contains(pre, want) {
		t.Fatal("the pre-fix blob does not carry the requested-value announce line")
	}
	if strings.Contains(pre, "retentionInForce") {
		t.Fatal("the pre-fix blob already routed through retentionInForce, so this control proves nothing")
	}
	// The count is the real control: three announce sites printed the raw
	// requested value. Counted by the shared phrasing rather than by `*linettl)`
	// -- the two `web` lines END with `*linettl)` while the `channel` line ends
	// with `*presencettl)`, so a suffix count finds 2 and would have been my own
	// miscount rather than a fact about the tree (it was, on the first run).
	if n := strings.Count(pre, "lines rot after %s"); n != 3 {
		t.Fatalf("pre-fix blob has %d announce sites, expected 3", n)
	}
}
