package ratchetwire

// A gap ledger that says "the count is a floor" while recording no losses at
// all was ACCEPTED, and the receive loop then printed "every message
// accounted for" over it.
//
// MEASURED 2026-12-05 on DESKTOP-V52NF2O, against the shipped decoder.
//
// `LostTruncated` means one of exactly two things, by its own doc comment: the
// enumerated `Lost` slice is a capped VIEW, or the persisted `LostTotal` has
// SATURATED at `maxRecordedLosses`. A ledger carrying
//
//     {"version":1,"lost":[],"lost_total":0,"lost_truncated":true}
//
// satisfies neither: nothing is enumerated, nothing is saturated, and the
// report simultaneously claims its own count is a lower bound and that the
// lower bound is zero. `decodeGapLedger` shipped it, because its shape check
// only ever asked the question in ONE direction --
//
//     !ledger.LostTruncated && ledger.LostTotal != uint64(len(ledger.Lost))
//
// i.e. "if you are NOT truncated, your total must match your enumeration". The
// converse was unguarded, so truncation was a free assertion: setting the flag
// made every other constraint vacuous.
//
// WHY IT MATTERS RATHER THAN BEING A SHAPE NIT. The two consumers of one report
// then published OPPOSITE verdicts about the same file, which is this
// repository's standing one-status-several-causes class:
//
//     receive loop   GapReport.Empty() true -> "e2 gaps: none -- every message
//                    accounted for"
//     status HUD     messageGapsCheck      -> "warning" ... "the persisted
//                    total saturated, so the count above is a LOWER BOUND"
//
// `Empty()` is the gate for the all-clear, and it reads five of the six loss
// fields -- `LostTruncated` is the one it omits. Its own doc comment claims
// "Every loss field decides this", so the FIELD was the thing that was wrong,
// not the sentence: a report may never be both truncated and empty.
//
// THE FIX IS AT THE BOUNDARY, NOT IN `Empty()`. Teaching `Empty()` to read the
// flag would make an unrepresentable report render as "not empty", which tells
// an operator that loss exists when the file records none. Refusing the ledger
// at the decoder keeps the flag meaning what its comment says, leaves `Empty()`
// honest for every report that can actually be constructed, and makes the
// unrepresentable shape unreachable by construction rather than by convention.
//
// REACHABILITY, stated exactly. The endpoint's own writer cannot produce this
// ledger: `noteLost` sets `lostTrunc` only after `lostGaps` reaches the cap, so
// a live process always pairs the flag with maxRecordedLosses recorded losses.
// The shape arrives only through the ON-DISK file, which is the boundary
// `ReadOnlyGaps` and the status HUD read without a live endpoint -- precisely
// the path this decoder exists to police. So this is an integrity-boundary
// defect, not a live writer bug, and it is recorded that way rather than
// dramatised.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// gapPinProtector builds the protector the ledger is sealed with. `filled` is
// this package's existing test helper.
func gapPinProtector(t *testing.T) *StateProtector {
	t.Helper()
	prot, err := NewStateProtector(filled(11))
	if err != nil {
		t.Fatalf("protector: %v", err)
	}
	return prot
}

// writeGapLedger seals a ledger body onto disk exactly as the writer would, so
// the decoder is reached through the same door a real run uses rather than by
// calling it directly with a struct.
func writeGapLedger(t *testing.T, dir string, body persistedGapLedger) {
	t.Helper()
	prot := gapPinProtector(t)
	plain, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal ledger: %v", err)
	}
	raw, err := prot.Seal(gapLedgerID, plain)
	if err != nil {
		t.Fatalf("seal ledger: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, gapLedgerFile), raw, 0o600); err != nil {
		t.Fatalf("write ledger: %v", err)
	}
}

func gapPinNow() time.Time { return time.Unix(1_767_000_000, 0) }

// ---------------------------------------------------------------------------
// PREMISE
// ---------------------------------------------------------------------------

// TestPremiseMaxRecordedLossesIsTheOnlyBackingForTruncation pins the constant
// the truncation claim is measured against. If the cap on LostTotal and the cap
// on len(Lost) ever diverged, "saturated" would mean two different numbers and
// every arm below would compare unrelated quantities.
func TestPremiseMaxRecordedLossesIsTheOnlyBackingForTruncation(t *testing.T) {
	if maxRecordedLosses != 256 {
		t.Fatalf("maxRecordedLosses = %d; this pin's fixtures are built on 256",
			maxRecordedLosses)
	}
	if maxRecordedLosses <= 0 {
		t.Fatal("the cap must be positive, or truncation could never be backed")
	}
}

// TestPremiseATruncatedEmptyReportIsBothEmptyAndTruncated states the
// contradiction as a value, before any file is written. This is the mechanism:
// `Empty()` ignores the flag, so a truncated report reads as "nothing missing".
func TestPremiseATruncatedEmptyReportIsBothEmptyAndTruncated(t *testing.T) {
	r := GapReport{LostTruncated: true}
	if !r.Empty() {
		t.Fatalf("Empty() = false for a report with no losses; this pin assumes "+
			"Empty ignores the flag, which is the defect it measures: %+v", r)
	}
	if !r.LostTruncated {
		t.Fatal("the fixture must carry the flag, or the contradiction is absent")
	}
	// The comparison that IS guarded, so the asymmetry is on the record: an
	// untruncated total that disagrees with its enumeration is refused, which
	// is exactly what truncation was allowed to skip.
	bad := persistedGapLedger{Version: 1, Lost: nil, LostTotal: 3,
		LostTruncated: false}
	if !(bad.LostTotal != uint64(len(bad.Lost))) {
		t.Fatal("the premise for the untruncated arm does not hold")
	}
}

// ---------------------------------------------------------------------------
// GUARD -- the decoder must refuse a truncation no cap backs
// ---------------------------------------------------------------------------

func TestTheDecoderRefusesTruncationWithNothingRecorded(t *testing.T) {
	dir := t.TempDir()
	writeGapLedger(t, dir, persistedGapLedger{
		Version:       1,
		Lost:          nil,
		LostTotal:     0,
		LostTruncated: true,
	})

	report, err := ReadOnlyGaps(dir, filled(11), gapPinNow())

	if err == nil {
		t.Fatalf("the decoder ACCEPTED a ledger claiming its count is a floor "+
			"while recording no losses; report=%+v Empty()=%v",
			report, report.Empty())
	}
	msg := err.Error()
	if !strings.Contains(msg, "truncat") && !strings.Contains(msg, "cap") {
		t.Fatalf("the refusal must name truncation or the cap, or an operator "+
			"cannot act on it: %v", err)
	}
}

func TestTheDecoderRefusesTruncationBelowTheCapWithSomeLosses(t *testing.T) {
	// Not just the empty case: a handful of recorded losses with a saturated
	// claim is the same unbacked assertion one step along, and it would leave
	// the flag a free assertion for any total under the cap.
	dir := t.TempDir()
	lost := make([]MessageGap, 5)
	for i := range lost {
		lost[i] = MessageGap{SessionID: [8]byte{1}, N: uint32(i)}
	}
	writeGapLedger(t, dir, persistedGapLedger{
		Version:       1,
		Lost:          lost,
		LostTotal:     5,
		LostTruncated: true,
	})

	if _, err := ReadOnlyGaps(dir, filled(11), gapPinNow()); err == nil {
		t.Fatal("the decoder ACCEPTED truncation at a total below the cap, so " +
			"the flag is still a free assertion")
	}
}

func TestTheDecoderStillAcceptsATruncationTheCapBacks(t *testing.T) {
	// KEPT: a genuine saturated ledger must keep loading, or the repair would
	// refuse the very state the writer produces.
	dir := t.TempDir()
	lost := make([]MessageGap, maxRecordedLosses)
	for i := range lost {
		lost[i] = MessageGap{SessionID: [8]byte{1}, N: uint32(i)}
	}
	writeGapLedger(t, dir, persistedGapLedger{
		Version:       1,
		Lost:          lost,
		LostTotal:     maxRecordedLosses,
		LostTruncated: true,
	})

	report, err := ReadOnlyGaps(dir, filled(11), gapPinNow())
	if err != nil {
		t.Fatalf("a saturated ledger the writer really produces was REFUSED: %v", err)
	}
	if !report.LostTruncated {
		t.Fatal("the saturated flag was dropped on load")
	}
	if report.Empty() {
		t.Fatal("a report holding maxRecordedLosses confirmed losses read as empty")
	}
	if got := len(report.Lost); got != maxRecordedLosses {
		t.Fatalf("enumerated losses = %d, want %d", got, maxRecordedLosses)
	}
}

func TestTheDecoderStillAcceptsAnHonestUntruncatedLedger(t *testing.T) {
	dir := t.TempDir()
	writeGapLedger(t, dir, persistedGapLedger{
		Version:       1,
		Lost:          []MessageGap{{SessionID: [8]byte{1}, N: 7}},
		LostTotal:     1,
		LostTruncated: false,
	})

	report, err := ReadOnlyGaps(dir, filled(11), gapPinNow())
	if err != nil {
		t.Fatalf("an honest ledger was refused: %v", err)
	}
	if report.Empty() || report.LostTruncated || report.LostTotal != 1 {
		t.Fatalf("honest ledger misread: %+v", report)
	}
}

func TestANoLossLedgerStillReadsAsNoLoss(t *testing.T) {
	// KEPT: the ordinary clean state must not become an error, or every fresh
	// install reports an integrity failure.
	dir := t.TempDir()
	writeGapLedger(t, dir, persistedGapLedger{
		Version: 1, Lost: nil, LostTotal: 0, LostTruncated: false,
	})

	report, err := ReadOnlyGaps(dir, filled(11), gapPinNow())
	if err != nil {
		t.Fatalf("a clean ledger was refused: %v", err)
	}
	if !report.Empty() {
		t.Fatalf("a clean ledger did not read as no loss: %+v", report)
	}
}
