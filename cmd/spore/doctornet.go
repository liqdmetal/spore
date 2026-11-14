package main

// doctor — LoRa modem-bridge check (live only).
//
// checkLoRaBridge reports the pager tier's real budget: the bridge's
// airtime/duty-cycle status. Notes carry counts only (no bridge URL,
// no device address) and make no live-radio claim. The wider network
// diagnostics lane (DNS/TLS/QUIC/latency/NAT/clock/storage/scorecard)
// lives in the same file's working-tree version and is committed
// separately; this slice is the LoRa-only part.

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/liqdmetal/spore/internal/lora"
)

// netProbeOpts configures the doctor probe checks. Every network input
// arrives via hooks so the logic is unit-testable without the internet.
type netProbeOpts struct {
	Host      string // host[:port] target for dns/tls/quic/latency ("" = skip)
	RelayBase string // relay base URL for the scorecard fetch ("" = skip)
	RelayPin  string // hex Ed25519 pubkey the scorecard must carry ("" = self-attested only)
	Dir       string // body-store dir for the storage integrity scan ("" = skip)
	EgressURL string // public egress echo (default https://ifconfig.me/ip)
	Timeout   time.Duration
	Chain     string // selected carrier chain ("lora" enables the bridge check)
	RPC       string // carrier RPC/bridge URL (the LoRa modem bridge for -chain lora)
	Network   string // carrier network/region profile (LoRa: EU868|US915|AU868)

	lookupIP func(ctx context.Context, host string) ([]string, error)
	httpGet  func(ctx context.Context, url string) (*http.Response, error)
	now      func() time.Time
}

// checkLoRaBridge reports the modem-bridge reachability + airtime/duty-cycle
// budget for `-chain lora`. Not configured degrades to a clear note (never a
// failure of the whole run); configured-but-unreachable is an honest failure
// (a bridge we cannot reach cannot field the pager). The note carries counts
// only (no bridge URL, no device address) and makes no live-radio claim: a
// scripted bridge fake answers the same status the real SX126x bridge would.
func checkLoRaBridge(o netProbeOpts) doctorCheck {
	if o.Chain != "lora" {
		return doctorCheck{Name: "lora-bridge", OK: true, Note: "skipped (carrier is not lora)"}
	}
	if o.RPC == "" {
		return doctorCheck{Name: "lora-bridge", OK: true, Note: "skipped (no LoRa bridge configured; pass -chain lora -rpc <bridge-url>) — no live radio probe attempted"}
	}
	region := o.Network
	if region == "" {
		region = "EU868"
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	st, err := lora.New(lora.Config{Region: region, BaseURL: o.RPC, DeliveryGuaranteed: true}).Status(ctx)
	if err != nil {
		// Redacted: the bridge error carries the full URL (dial/HTTP
		// errors embed it), which never belongs in a pasteable report.
		return doctorCheck{Name: "lora-bridge", OK: false, Note: "LoRa modem bridge unreachable (check -rpc bridge URL; no address recorded)"}
	}
	// Airtime tiers (lora.ClassifyDuty, shared with the bridge status
	// attestation): OK <70%, WARN >=70% or <15 frames left, CRIT >=85% or
	// <5 frames left, EXHAUSTED >=100%. Budget <=0 (unknown) fires no tier.
	// Notes carry counts only (never URL/address/payload) and keep the
	// no-live-radio disclaimer. WARN stays OK (non-failing); CRIT and
	// EXHAUSTED fail the check (and thus the doctor exit code), as before.
	//
	// No logging here: doctor is a stateless, redacted snapshot. Edge-
	// triggered/hysteresis/debounce alerting needs alert history and
	// belongs in a production bridge (which owns the debit timestamps);
	// the reference bridge in internal/lora is silent by privacy design,
	// so there is no natural log seam to reuse. JSON stays v1: the
	// read-only report never probes, so lora-bridge remains "skipped"
	// there and no new fields are added.
	tier, frames, sfEstimate := lora.ClassifyDuty(st.AirtimeUsedMS, st.AirtimeBudgetMS, st.SpreadingFactor)
	// Display the *effective* SF: PointerAirtimeMS falls back to SF10 for
	// out-of-range values, and the note marks that fallback as an estimate
	// rather than presenting the reported value as measured.
	effectiveSF := st.SpreadingFactor
	if sfEstimate {
		effectiveSF = 10
	}
	sfNote := fmt.Sprintf("SF%d", effectiveSF)
	if sfEstimate {
		sfNote += " (estimate)"
	}
	base := fmt.Sprintf("LoRa bridge reachable: airtime %.0f/%.0f ms (duty %.1f%%), %s, RX window %ds, seq %d",
		st.AirtimeUsedMS, st.AirtimeBudgetMS, st.DutyCyclePct, sfNote, st.ReceiveWindowSec, st.Seq)
	switch tier {
	case lora.DutyExhausted:
		return doctorCheck{Name: "lora-bridge", OK: false, Note: base + " (bridge status; no live radio claim) — DUTY-CYCLE BUDGET EXHAUSTED (no TX until it rolls)"}
	case lora.DutyCrit:
		return doctorCheck{Name: "lora-bridge", OK: false, Note: fmt.Sprintf("⚠ LoRa airtime %.0f%% (%.0f/%.0f ms, duty %.1f%%), %s, RX window %ds, seq %d, ~%.0f frames left (bridge status; no live radio claim) — DUTY-CYCLE CRITICAL (no TX margin; sends will refuse)",
			st.AirtimeUsedMS/st.AirtimeBudgetMS*100, st.AirtimeUsedMS, st.AirtimeBudgetMS, st.DutyCyclePct, sfNote, st.ReceiveWindowSec, st.Seq, frames)}
	case lora.DutyWarn:
		return doctorCheck{Name: "lora-bridge", OK: true, Note: fmt.Sprintf("⚠ LoRa airtime %.0f%% (%.0f/%.0f ms, duty %.1f%%), %s, RX window %ds, seq %d, ~%.0f frames left (bridge status; no live radio claim) — DUTY-CYCLE WARNING (wait for the window to roll; do not retry-loop sends)",
			st.AirtimeUsedMS/st.AirtimeBudgetMS*100, st.AirtimeUsedMS, st.AirtimeBudgetMS, st.DutyCyclePct, sfNote, st.ReceiveWindowSec, st.Seq, frames)}
	default:
		return doctorCheck{Name: "lora-bridge", OK: true, Note: base + " (bridge status; no live radio claim)"}
	}
}
