package lora

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestClassifyDutyBoundaries(t *testing.T) {
	// Budget 360000 (10x) so frames-remaining stays far above the
	// override lines and only utilization decides: SF10 frame = 780.3 ms.
	cases := []struct {
		name     string
		used     float64
		wantTier DutyTier
	}{
		{"69% ok", 248400, DutyOK},
		{"70% warn", 252000, DutyWarn},
		{"85% crit", 306000, DutyCrit},
		{"100% exhausted", 360000, DutyExhausted},
		{"5% ok many frames", 18000, DutyOK},
	}
	for _, tc := range cases {
		tier, frames, est := ClassifyDuty(tc.used, 360000, 10)
		if est {
			t.Fatalf("%s: SF10 must not be an estimate", tc.name)
		}
		if tier != tc.wantTier {
			t.Fatalf("%s: tier = %v, want %v (frames %.1f)", tc.name, tier, tc.wantTier, frames)
		}
	}
	// At the 36000 budget, 69% leaves only ~14 frames: the frames-
	// remaining override promotes it to WARN despite util < 70.
	if tier, _, _ := ClassifyDuty(24840, 36000, 10); tier != DutyWarn {
		t.Fatalf("69%% at small budget: tier = %v, want warn (frames override)", tier)
	}
}

func TestClassifyDutyFramesOverride(t *testing.T) {
	// Tiny budget, zero utilization: 3600/780 = 4.6 frames -> CRIT.
	tier, frames, _ := ClassifyDuty(0, 3600, 10)
	if tier != DutyCrit || frames < 4 || frames > 5 {
		t.Fatalf("tiny budget: tier=%v frames=%.1f, want crit/~4.6", tier, frames)
	}
	// 10000/780 = 12.8 frames -> WARN at 0% utilization.
	tier, frames, _ = ClassifyDuty(0, 10000, 10)
	if tier != DutyWarn || frames < 12 || frames > 13 {
		t.Fatalf("small budget: tier=%v frames=%.1f, want warn/~12.8", tier, frames)
	}
	// Large budget, low utilization: OK.
	tier, _, _ = ClassifyDuty(1800, 36000, 10)
	if tier != DutyOK {
		t.Fatalf("large budget: tier=%v, want ok", tier)
	}
}

func TestClassifyDutyUnknownBudgetSuppresses(t *testing.T) {
	for _, budget := range []float64{0, -1} {
		tier, frames, _ := ClassifyDuty(999999, budget, 10)
		if tier != DutyOK || frames != -1 {
			t.Fatalf("budget %.0f: tier=%v frames=%.0f, want ok/-1 (unknown fires nothing)", budget, tier, frames)
		}
	}
}

func TestClassifyDutySFallbackMarkedEstimate(t *testing.T) {
	_, _, est := ClassifyDuty(100, 36000, 99)
	if !est {
		t.Fatal("SF99 must be marked estimate (SF10 fallback)")
	}
	_, _, est = ClassifyDuty(100, 36000, 10)
	if est {
		t.Fatal("SF10 must not be an estimate")
	}
	// Frames at the fallback equal SF10 frames.
	_, f99, _ := ClassifyDuty(0, 36000, 99)
	_, f10, _ := ClassifyDuty(0, 36000, 10)
	if f99 != f10 {
		t.Fatalf("fallback frames %.1f != SF10 frames %.1f", f99, f10)
	}
}

func TestBridgeStatusAttestationRoundTrip(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	// Use a fixed seed for determinism.
	priv = ed25519.NewKeyFromSeed(make([]byte, 32))
	st := &Status{AirtimeUsedMS: 30600, AirtimeBudgetMS: 36000, DutyCyclePct: 1.0, SpreadingFactor: 10, ReceiveWindowSec: 2, Seq: 7}
	raw, err := BuildBridgeStatusAttestation(priv, st, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	att, err := VerifyBridgeStatusAttestation(raw)
	if err != nil {
		t.Fatal(err)
	}
	if att.Schema != BridgeStatusSchema || att.DutyState != "crit" || att.Seq != 7 || att.TimestampSec != 1700000000 {
		t.Fatalf("attestation wrong: %+v", att)
	}
	if att.FramesRemaining < 6 || att.FramesRemaining > 7 {
		t.Fatalf("frames remaining = %.1f, want ~6.9", att.FramesRemaining)
	}
	// Tamper: flipping a digit in the payload must fail verification.
	tampered := strings.Replace(string(raw), "30600", "30601", 1)
	if _, err := VerifyBridgeStatusAttestation([]byte(tampered)); err == nil {
		t.Fatal("tampered attestation must fail verification")
	}
	// Bad key / nil status.
	if _, err := BuildBridgeStatusAttestation(ed25519.PrivateKey{1, 2, 3}, st, time.Now()); err == nil {
		t.Fatal("bad private key must fail")
	}
	if _, err := BuildBridgeStatusAttestation(priv, nil, time.Now()); err == nil {
		t.Fatal("nil status must fail")
	}
}
