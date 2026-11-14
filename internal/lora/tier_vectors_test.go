package lora

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"testing"
)

// Cross-repo parity guard (with aurora's test_aurora_lora_tier_parity.py):
// testdata/duty_vectors.json snapshots ClassifyDuty's boundary behavior.
// TestClassifyDutyVectorsMatchCode recomputes every vector from the live
// code, so editing the tier rules without regenerating the vectors fails
// here instead of silently drifting from the Python shim's mirror; the
// Aurora test then fails if the Python mirror moves away from them.
//
// Regenerate the vectors after an intentional tier-rule change with:
//
//	SPORE_UPDATE_DUTY_VECTORS=1 go test ./internal/lora/ -run TestGenerateDutyVectors -count=1
//
// The boundary inputs below are the single source for both generation
// and verification — the committed JSON is their ClassifyDuty output,
// never hand-edited. Aurora's live parity test prints the same vectors
// to stdout (SPORE_PRINT_DUTY_VECTORS=1, TestPrintDutyVectors) and runs
// them against the Python mirror, so generation is exercised end to
// end without a checked-in generator program.
type dutyVectorInput struct {
	UsedMS   float64 `json:"used_ms"`
	BudgetMS float64 `json:"budget_ms"`
	SF       int     `json:"sf"`
}

type dutyVector struct {
	dutyVectorInput
	Tier         string  `json:"tier"`
	FramesRemain float64 `json:"frames_remaining"`
	SFEstimate   bool    `json:"sf_estimate"`
}

// dutyVectorInputs covers every tier boundary from both directions:
// utilization 70%/85%/100% (just below / at / above), frames-remaining
// 15/5 overrides, unknown budgets (0 and negative), and SF range edges
// (7/12 inside, 5/13 outside -> SF10 estimate fallback).
func dutyVectorInputs() []dutyVectorInput {
	return []dutyVectorInput{
		{0, 36000, 10},       // empty budget window, SF10
		{24295, 36000, 10},   // frames-remaining just above 15
		{24296, 36000, 10},   // frames-remaining just below 15 -> warn
		{25199, 36000, 10},   // 69.99% util, frames override -> warn
		{25500, 36000, 10},   // 70.8% util -> warn
		{30599, 36000, 10},   // util just below 85% -> warn
		{30600, 36000, 10},   // util at 85% -> crit
		{33000, 36000, 9},    // SF9 crit
		{34000, 36000, 10},   // frames-remaining below 5 -> crit
		{35000, 36000, 10},   // crit, near exhaustion
		{35999, 36000, 10},   // last ms before exhaustion
		{36000, 36000, 10},   // used == budget -> exhausted
		{36001, 36000, 10},   // used > budget -> exhausted
		{50000, 36000, 12},   // over budget at SF12 -> exhausted
		{0, 0, 10},           // unknown budget -> ok, no tier fires
		{1000, -1, 10},       // negative budget -> ok, no tier fires
		{0, 36000, 7},        // SF7 lower edge (measured)
		{1000, 36000, 12},    // SF12 upper edge, frames override -> warn
		{0, 36000, 5},        // SF below range -> SF10 estimate
		{0, 36000, 13},       // SF above range -> SF10 estimate
		{20000, 36000, 8},    // SF8 ok
		{3000, 36000, 11},    // SF11 ok
		{248400, 360000, 10}, // 69% at 10x budget: util-only boundary, frames far above 15 -> ok
		{252000, 360000, 10}, // util at 70% -> warn (no frames override at this budget)
		{306000, 360000, 10}, // util at 85% -> crit (no frames override at this budget)
		{324000, 360000, 10}, // util at 90% -> crit
	}
}

// dutyVectors generates the expected output for every boundary input
// from the live ClassifyDuty. frames is rounded to 4 decimals (the
// precision the committed JSON and the Python tolerance are built on).
func dutyVectors() []dutyVector {
	inputs := dutyVectorInputs()
	out := make([]dutyVector, len(inputs))
	for i, in := range inputs {
		tier, frames, est := ClassifyDuty(in.UsedMS, in.BudgetMS, in.SF)
		out[i] = dutyVector{
			dutyVectorInput: in,
			Tier:            tier.String(),
			FramesRemain:    math.Round(frames*10000) / 10000,
			SFEstimate:      est,
		}
	}
	return out
}

func marshalDutyVectors(t *testing.T) []byte {
	t.Helper()
	raw, err := json.MarshalIndent(struct {
		Vectors []dutyVector `json:"vectors"`
	}{Vectors: dutyVectors()}, "", "  ")
	if err != nil {
		t.Fatalf("marshal vectors: %v", err)
	}
	return append(raw, '\n')
}

func TestClassifyDutyVectorsMatchCode(t *testing.T) {
	raw, err := os.ReadFile("testdata/duty_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file struct {
		Vectors []dutyVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	want := dutyVectors()
	if len(file.Vectors) < 15 {
		t.Fatalf("only %d vectors committed, want the full boundary set", len(file.Vectors))
	}
	if len(file.Vectors) != len(want) {
		t.Fatalf("vectors file has %d entries, generator produces %d (regenerate with SPORE_UPDATE_DUTY_VECTORS=1)",
			len(file.Vectors), len(want))
	}
	for i, v := range file.Vectors {
		g := want[i]
		if v.UsedMS != g.UsedMS || v.BudgetMS != g.BudgetMS || v.SF != g.SF {
			t.Fatalf("vector %d: input (%v/%v/SF%d) != boundary input (%v/%v/SF%d)",
				i, v.UsedMS, v.BudgetMS, v.SF, g.UsedMS, g.BudgetMS, g.SF)
		}
		if v.Tier != g.Tier {
			t.Fatalf("vector %d (%v/%v/SF%d): tier = %s, want %s", i, v.UsedMS, v.BudgetMS, v.SF, v.Tier, g.Tier)
		}
		if math.Abs(v.FramesRemain-g.FramesRemain) > 0.0001 {
			t.Fatalf("vector %d: frames = %v, want %v", i, v.FramesRemain, g.FramesRemain)
		}
		if v.SFEstimate != g.SFEstimate {
			t.Fatalf("vector %d: sf_estimate = %v, want %v", i, v.SFEstimate, g.SFEstimate)
		}
	}
}

// TestGenerateDutyVectors rewrites testdata/duty_vectors.json from the
// live code. Skipped unless SPORE_UPDATE_DUTY_VECTORS=1 — normal test
// runs never mutate the tree.
func TestGenerateDutyVectors(t *testing.T) {
	if os.Getenv("SPORE_UPDATE_DUTY_VECTORS") != "1" {
		t.Skip("set SPORE_UPDATE_DUTY_VECTORS=1 to regenerate testdata/duty_vectors.json")
	}
	if err := os.WriteFile("testdata/duty_vectors.json", marshalDutyVectors(t), 0o644); err != nil {
		t.Fatalf("write vectors: %v", err)
	}
}

// TestPrintDutyVectors prints the freshly generated vectors between
// markers for cross-language consumers (Aurora's tier-parity test runs
// them against the Python mirror). Skipped unless
// SPORE_PRINT_DUTY_VECTORS=1.
func TestPrintDutyVectors(t *testing.T) {
	if os.Getenv("SPORE_PRINT_DUTY_VECTORS") != "1" {
		t.Skip("set SPORE_PRINT_DUTY_VECTORS=1 to print generated vectors")
	}
	fmt.Println("DUTY_VECTORS_JSON_BEGIN")
	fmt.Print(string(marshalDutyVectors(t)))
	fmt.Println("DUTY_VECTORS_JSON_END")
}
