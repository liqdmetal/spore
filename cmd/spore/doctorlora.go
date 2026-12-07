package main

// doctor — LoRa modem-bridge check (live only).
//
// checkLoRaBridge reports the pager tier's real budget: the bridge's
// airtime/duty-cycle status, plus a best-effort round-trip self-test
// (send a test pointer to the bridge's own address and poll it back)
// that proves the send→receive path when the bridge can hear its own
// TX. Notes carry counts only (no bridge URL, no device address).
// The wider network diagnostics lane (DNS/TLS/QUIC/latency/NAT/clock/
// storage/scorecard) lives in doctornet.go; this file is the
// LoRa-only part so the two lanes can be committed independently.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/lora"
)

// probeLoRaRoundTrip sends one random V1 test pointer to the
// bridge's own opaque address and polls for it back from the seq
// cursor captured before the send. It returns (verified, note):
// verified is true only when the exact pointer bytes come back on
// /recv — the full send→air→receive→poll path. A missed loopback
// (a real half-duplex SX126x typically cannot hear its own TX) is
// NOT a failure: the note says so honestly and the check stays OK,
// because the bridge already accepted the send. Errors are never
// echoed into the note (they could carry the bridge URL through
// the dial path).
func probeLoRaRoundTrip(ctx context.Context, be *lora.Backend, since uint64) (bool, string) {
	pointer := make([]byte, lora.PointerV1Size)
	if _, err := rand.Read(pointer); err != nil {
		return false, "round-trip probe unavailable (no entropy)"
	}
	pointer[0] = lora.PointerV1Version
	pointer[1] = lora.PointerReserved
	// Deadline field (offset 66, 8 bytes LE) must be nonzero for a
	// valid V1 pointer; a day ahead is plenty for the probe window.
	binary.LittleEndian.PutUint64(pointer[66:74], uint64(time.Now().Unix()+86400))
	if _, err := be.PostPayload(ctx, "doctor-selftest", chain.Payload(pointer), 0); err != nil {
		return false, "round-trip probe: send refused (duty pre-flight or bridge error; no address recorded)"
	}
	// One immediate poll (instant on the in-memory reference
	// bridge), then one retry after a beat for real-air airtime.
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				break
			case <-time.After(500 * time.Millisecond):
			}
		}
		in, err := be.ListIncoming(ctx, since)
		if err != nil {
			break
		}
		for _, f := range in {
			if bytes.Equal([]byte(f.Payload), pointer) {
				return true, "round-trip verified (test pointer sent and received back)"
			}
		}
	}
	return false, "round-trip not observed (bridge may not hear its own TX; a missing loopback does not prove the send path is broken)"
}

// checkLoRaBridge reports the modem-bridge reachability + airtime/duty-cycle
// budget for `-chain lora`. Not configured degrades to a clear note (never a
// failure of the whole run); configured-but-unreachable is an honest failure
// (a bridge we cannot reach cannot field the pager). The note carries counts
// only (no bridge URL, no device address). JSON mode never calls this
// (read-only report, doctorjson.go) — the round-trip probe only runs here.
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
	be := lora.New(lora.Config{Region: region, BaseURL: o.RPC, DeliveryGuaranteed: true})
	st, err := be.Status(ctx)
	if err != nil {
		// Redacted: the bridge error carries the full URL (dial/HTTP
		// errors embed it), which never belongs in a pasteable report.
		return doctorCheck{Name: "lora-bridge", OK: false, Note: "LoRa modem bridge unreachable (check -rpc bridge URL; no address recorded)"}
	}
	// Airtime tiers (lora.ClassifyDuty, shared with the bridge status
	// attestation): OK <70%, WARN >=70% or <15 frames left, CRIT >=85% or
	// <5 frames left, EXHAUSTED >=100%. Budget <=0 (unknown) fires no tier.
	// Notes carry counts only (never URL/address/payload). WARN stays OK
	// (non-failing); CRIT and EXHAUSTED fail the check (and thus the
	// doctor exit code), as before.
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
	// Round-trip self-test: only where a send is actually possible
	// (OK/WARN tiers). Exhausted/critical bridges refuse sends by
	// design, so there is nothing to prove there; the tier notes
	// below keep their existing claim.
	roundTrip := ""
	if tier == lora.DutyOK || tier == lora.DutyWarn {
		if _, note := probeLoRaRoundTrip(ctx, be, st.Seq); note != "" {
			roundTrip = " — " + note
		}
	}
	switch tier {
	case lora.DutyExhausted:
		return doctorCheck{Name: "lora-bridge", OK: false, Note: base + " (bridge status; no live radio claim) — DUTY-CYCLE BUDGET EXHAUSTED (no TX until it rolls)"}
	case lora.DutyCrit:
		return doctorCheck{Name: "lora-bridge", OK: false, Note: fmt.Sprintf("⚠ LoRa airtime %.0f%% (%.0f/%.0f ms, duty %.1f%%), %s, RX window %ds, seq %d, ~%.0f frames left (bridge status; no live radio claim) — DUTY-CYCLE CRITICAL (no TX margin; sends will refuse)",
			st.AirtimeUsedMS/st.AirtimeBudgetMS*100, st.AirtimeUsedMS, st.AirtimeBudgetMS, st.DutyCyclePct, sfNote, st.ReceiveWindowSec, st.Seq, frames)}
	case lora.DutyWarn:
		return doctorCheck{Name: "lora-bridge", OK: true, Note: fmt.Sprintf("⚠ LoRa airtime %.0f%% (%.0f/%.0f ms, duty %.1f%%), %s, RX window %ds, seq %d, ~%.0f frames left (bridge status; no live radio claim)%s — DUTY-CYCLE WARNING (wait for the window to roll; do not retry-loop sends)",
			st.AirtimeUsedMS/st.AirtimeBudgetMS*100, st.AirtimeUsedMS, st.AirtimeBudgetMS, st.DutyCyclePct, sfNote, st.ReceiveWindowSec, st.Seq, frames, roundTrip)}
	default:
		return doctorCheck{Name: "lora-bridge", OK: true, Note: base + " (bridge status; no live radio claim)" + roundTrip}
	}
}
