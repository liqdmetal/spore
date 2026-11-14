package lora

// Duty tiers for hotspot-operator alerting, shared by `spore doctor`
// (checkLoRaBridge) and the bridge status attestation (attest.go) so the
// two surfaces can never disagree about what "near exhaustion" means.
//
// The classifier is a pure function of one Status snapshot: doctor is a
// stateless one-shot probe and keeps no alert history. Hysteresis,
// debounce and edge-triggered logging therefore belong bridge-side in a
// production bridge (see the comment in checkLoRaBridge) — this package
// deliberately provides no logging and no alert state.
type DutyTier int

const (
	DutyOK DutyTier = iota
	DutyWarn
	DutyCrit
	DutyExhausted
)

// String is the stable machine-readable tier name for notes/attestations.
func (t DutyTier) String() string {
	switch t {
	case DutyWarn:
		return "warn"
	case DutyCrit:
		return "crit"
	case DutyExhausted:
		return "exhausted"
	default:
		return "ok"
	}
}

const (
	// WarnUtilPct is the utilization at/above which the tier is Warn.
	WarnUtilPct = 70.0
	// CritUtilPct is the utilization at/above which the tier is Crit.
	CritUtilPct = 85.0
	// WarnFramesRemaining is the frames-left below which the tier is Warn
	// regardless of utilization (catches tiny budgets).
	WarnFramesRemaining = 15.0
	// CritFramesRemaining is the frames-left below which the tier is Crit.
	CritFramesRemaining = 5.0
)

// ClassifyDuty maps one airtime snapshot to a tier. Rules, in order:
//
//   - budget <= 0 (unknown): DutyOK — no tier ever fires on an unknown
//     budget, and framesRemaining is reported as -1 (not meaningful).
//   - used >= budget: DutyExhausted.
//   - util >= 85% or framesRemaining < 5: DutyCrit.
//   - util >= 70% or framesRemaining < 15: DutyWarn.
//   - otherwise: DutyOK.
//
// framesRemaining = (budget-used) / PointerAirtimeMS(sf). PointerAirtimeMS
// already falls back to SF10 for sf outside 7-12; sfEstimate reports
// whether that fallback was used, so callers must mark the estimate
// rather than presenting it as measured.
func ClassifyDuty(usedMS, budgetMS float64, sf int) (tier DutyTier, framesRemaining float64, sfEstimate bool) {
	if budgetMS <= 0 {
		return DutyOK, -1, sf < 7 || sf > 12
	}
	sfEstimate = sf < 7 || sf > 12
	framesRemaining = (budgetMS - usedMS) / PointerAirtimeMS(sf)
	if framesRemaining < 0 {
		framesRemaining = 0
	}
	util := usedMS / budgetMS * 100
	switch {
	case usedMS >= budgetMS:
		return DutyExhausted, framesRemaining, sfEstimate
	case util >= CritUtilPct || framesRemaining < CritFramesRemaining:
		return DutyCrit, framesRemaining, sfEstimate
	case util >= WarnUtilPct || framesRemaining < WarnFramesRemaining:
		return DutyWarn, framesRemaining, sfEstimate
	default:
		return DutyOK, framesRemaining, sfEstimate
	}
}
