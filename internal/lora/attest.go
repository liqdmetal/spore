// Signed bridge status attestation — the LoRa counterpart of the relay
// scorecard (internal/relay/scorecard.go), deliberately a *separate*
// schema and signer domain: a relay's scorecard attests relay metrics
// (pending/pushed/pulled/…) and must not carry bridge duty fields, and
// VerifyScorecard rejects unknown schemas, so the two can never be
// confused. Reuses only the envelope *pattern* (verbatim signed payload
// + hex Ed25519 signature, pubkey inside the payload, callers SHOULD pin
// the pubkey out-of-band).
//
// This type is additive and opt-in: no existing bridge, relay or doctor
// path requires it. A production bridge that wants operator alerting
// signs its Status (plus the shared ClassifyDuty tier) with its own
// long-lived Ed25519 seed; doctor can then verify and render it exactly
// like a relay scorecard. Until such a bridge exists this is a
// self-contained, tested building block — not a wired-up service.
package lora

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// BridgeStatusSchema is the versioned attestation schema. Bump it on any
// field change; never reuse it for relay metrics.
const BridgeStatusSchema = "spore/lora-bridge-status/v1"

// BridgeStatusAttestation is the signed payload: counts and the duty
// tier only — never a bridge URL, device address, or payload.
type BridgeStatusAttestation struct {
	Schema           string  `json:"schema"`
	Pubkey           string  `json:"pubkey"` // hex Ed25519 pubkey that signed it
	AirtimeUsedMS    float64 `json:"airtime_used_ms"`
	AirtimeBudgetMS  float64 `json:"airtime_budget_ms"`
	DutyCyclePct     float64 `json:"duty_cycle_pct"`
	SpreadingFactor  int     `json:"sf"`
	ReceiveWindowSec int     `json:"rx_window_s"`
	Seq              uint64  `json:"seq"`
	DutyState        string  `json:"duty_state"`       // ok|warn|crit|exhausted (ClassifyDuty)
	FramesRemaining  float64 `json:"frames_remaining"` // -1 when budget unknown
	TimestampSec     int64   `json:"ts"`
}

// signedAttestation is the on-the-wire envelope, mirroring the relay
// scorecard's: the payload verbatim plus its signature.
type signedAttestation struct {
	Payload json.RawMessage `json:"payload"`
	Sig     string          `json:"sig"`
}

// BuildBridgeStatusAttestation signs one Status snapshot (with its duty
// tier) under priv. priv must be an Ed25519 private key; use
// ed25519.NewKeyFromSeed on a strong, long-lived seed.
func BuildBridgeStatusAttestation(priv ed25519.PrivateKey, st *Status, now time.Time) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("lora: attestation: bad Ed25519 private key")
	}
	if st == nil {
		return nil, errors.New("lora: attestation: nil status")
	}
	tier, frames, _ := ClassifyDuty(st.AirtimeUsedMS, st.AirtimeBudgetMS, st.SpreadingFactor)
	att := BridgeStatusAttestation{
		Schema:           BridgeStatusSchema,
		Pubkey:           hex.EncodeToString([]byte(priv.Public().(ed25519.PublicKey))),
		AirtimeUsedMS:    st.AirtimeUsedMS,
		AirtimeBudgetMS:  st.AirtimeBudgetMS,
		DutyCyclePct:     st.DutyCyclePct,
		SpreadingFactor:  st.SpreadingFactor,
		ReceiveWindowSec: st.ReceiveWindowSec,
		Seq:              st.Seq,
		DutyState:        tier.String(),
		FramesRemaining:  frames,
		TimestampSec:     now.Unix(),
	}
	payload, err := json.Marshal(att)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedAttestation{Payload: payload, Sig: hex.EncodeToString(ed25519.Sign(priv, payload))})
}

// VerifyBridgeStatusAttestation parses and verifies an attestation body.
// It proves internal consistency only; callers SHOULD additionally compare
// the pubkey against an out-of-band pin (same caveat as VerifyScorecard).
func VerifyBridgeStatusAttestation(raw []byte) (BridgeStatusAttestation, error) {
	var env signedAttestation
	if err := json.Unmarshal(raw, &env); err != nil {
		return BridgeStatusAttestation{}, fmt.Errorf("lora: attestation: %w", err)
	}
	if len(env.Payload) == 0 || env.Sig == "" {
		return BridgeStatusAttestation{}, errors.New("lora: attestation: missing payload or signature")
	}
	var att BridgeStatusAttestation
	if err := json.Unmarshal(env.Payload, &att); err != nil {
		return BridgeStatusAttestation{}, fmt.Errorf("lora: attestation payload: %w", err)
	}
	if att.Schema != BridgeStatusSchema {
		return BridgeStatusAttestation{}, fmt.Errorf("lora: attestation: unknown schema %q", att.Schema)
	}
	pub, err := hex.DecodeString(att.Pubkey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return BridgeStatusAttestation{}, errors.New("lora: attestation: bad pubkey")
	}
	sig, err := hex.DecodeString(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return BridgeStatusAttestation{}, errors.New("lora: attestation: bad signature encoding")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), env.Payload, sig) {
		return BridgeStatusAttestation{}, errors.New("lora: attestation: signature does not verify")
	}
	// The duty_state must agree with the counts it attests: a signer (or
	// a forger replaying an old payload under a new key) cannot claim
	// "ok" over an exhausted budget.
	tier, _, _ := ClassifyDuty(att.AirtimeUsedMS, att.AirtimeBudgetMS, att.SpreadingFactor)
	if tier.String() != att.DutyState {
		return BridgeStatusAttestation{}, errors.New("lora: attestation: duty_state disagrees with airtime counts")
	}
	return att, nil
}
