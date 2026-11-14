package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/lora"
)

func fakeBridge(t *testing.T, used, budget, duty float64, sf int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"airtime_used_ms": used, "airtime_budget_ms": budget,
			"duty_cycle_pct": duty, "sf": sf, "rx_window_s": 2, "seq": 9,
		})
	}))
}

// TestCheckLoRaBridgeReachable: configured bridge answering → OK with
// airtime/duty counts (redacted: no URL in the note).
func TestCheckLoRaBridgeReachable(t *testing.T) {
	srv := fakeBridge(t, 1800, 36000, 5.0, 10)
	defer srv.Close()
	o := netProbeOpts{Timeout: 5 * time.Second, Chain: "lora", RPC: srv.URL}
	c := checkLoRaBridge(o)
	if !c.OK {
		t.Fatalf("reachable bridge must be OK: %+v", c)
	}
	for _, want := range []string{"bridge reachable", "airtime 1800/36000", "duty 5.0%", "SF10", "RX window 2s", "seq 9"} {
		if !strings.Contains(c.Note, want) {
			t.Fatalf("note missing %q: %q", want, c.Note)
		}
	}
	if strings.Contains(c.Note, srv.URL) {
		t.Fatalf("redaction leak: note contains the bridge URL: %q", c.Note)
	}
	if !strings.Contains(c.Note, "no live radio claim") {
		t.Fatalf("note must disclaim live radio probe: %q", c.Note)
	}
}

// TestCheckLoRaBridgeExhausted: budget used up is a failure even when the
// bridge answers.
func TestCheckLoRaBridgeExhausted(t *testing.T) {
	srv := fakeBridge(t, 36000, 36000, 99.0, 10)
	defer srv.Close()
	o := netProbeOpts{Timeout: 5 * time.Second, Chain: "lora", RPC: srv.URL}
	c := checkLoRaBridge(o)
	if c.OK {
		t.Fatalf("exhausted budget must fail: %+v", c)
	}
	if !strings.Contains(c.Note, "DUTY-CYCLE BUDGET EXHAUSTED") {
		t.Fatalf("exhaustion must be named: %q", c.Note)
	}
}

// TestCheckLoRaBridgeUnreachable: configured but dead bridge → honest failure.
func TestCheckLoRaBridgeUnreachable(t *testing.T) {
	o := netProbeOpts{Timeout: 2 * time.Second, Chain: "lora", RPC: "http://127.0.0.1:9"}
	c := checkLoRaBridge(o)
	if c.OK {
		t.Fatalf("unreachable bridge must fail: %+v", c)
	}
	if strings.Contains(c.Note, "127.0.0.1:9") {
		t.Fatalf("redaction leak: note contains the bridge host: %q", c.Note)
	}
}

// TestCheckLoRaBridgeNotConfigured: chain=lora with no RPC degrades to a
// clear note (never a run-killer); non-lora chains skip cleanly.
func TestCheckLoRaBridgeNotConfigured(t *testing.T) {
	c := checkLoRaBridge(netProbeOpts{Timeout: 2 * time.Second, Chain: "lora"})
	if !c.OK {
		t.Fatalf("unconfigured lora must degrade, not fail: %+v", c)
	}
	if !strings.Contains(c.Note, "no LoRa bridge configured") || !strings.Contains(c.Note, "no live radio probe") {
		t.Fatalf("not-configured note must be clear: %q", c.Note)
	}
	c2 := checkLoRaBridge(netProbeOpts{Timeout: 2 * time.Second, Chain: "dero"})
	if !c2.OK || c2.Name != "lora-bridge" {
		t.Fatalf("other chains must skip cleanly: %+v", c2)
	}
}

// Tier tests: OK <70%, WARN >=70% (non-failing), CRIT >=85% (failing),
// EXHAUSTED >=100% (failing). Budget 360000 keeps frames-remaining far
// above the override lines so utilization alone decides.
func TestCheckLoRaBridgeTiers(t *testing.T) {
	cases := []struct {
		name    string
		used    float64
		wantOK  bool
		wantSub string
	}{
		{"69% ok", 248400, true, "bridge reachable"},
		{"70% warn", 252000, true, "DUTY-CYCLE WARNING"},
		{"85% crit", 306000, false, "DUTY-CYCLE CRITICAL"},
		{"100% exhausted", 360000, false, "DUTY-CYCLE BUDGET EXHAUSTED"},
	}
	for _, tc := range cases {
		srv := fakeBridge(t, tc.used, 360000, 1.0, 10)
		c := checkLoRaBridge(netProbeOpts{Timeout: 5 * time.Second, Chain: "lora", RPC: srv.URL})
		srv.Close()
		if c.OK != tc.wantOK {
			t.Fatalf("%s: OK = %v, want %v (note %q)", tc.name, c.OK, tc.wantOK, c.Note)
		}
		if !strings.Contains(c.Note, tc.wantSub) {
			t.Fatalf("%s: note missing %q: %q", tc.name, tc.wantSub, c.Note)
		}
		if !strings.Contains(c.Note, "no live radio claim") {
			t.Fatalf("%s: disclaimer missing: %q", tc.name, c.Note)
		}
		if strings.Contains(c.Note, srv.URL) {
			t.Fatalf("%s: redaction leak: %q", tc.name, c.Note)
		}
		if tc.wantSub == "DUTY-CYCLE WARNING" && !strings.Contains(c.Note, "frames left") {
			t.Fatalf("%s: warn note must carry frames-remaining: %q", tc.name, c.Note)
		}
	}
}

// Frames-remaining override at the doctor level: tiny budget, 0% used,
// but only ~4.6 frames left → CRIT (fails) despite low utilization.
func TestCheckLoRaBridgeFramesOverride(t *testing.T) {
	srv := fakeBridge(t, 0, 3600, 1.0, 10)
	defer srv.Close()
	c := checkLoRaBridge(netProbeOpts{Timeout: 5 * time.Second, Chain: "lora", RPC: srv.URL})
	if c.OK {
		t.Fatalf("frames-override must fail: %+v", c)
	}
	if !strings.Contains(c.Note, "DUTY-CYCLE CRITICAL") || !strings.Contains(c.Note, "frames left") {
		t.Fatalf("override note wrong: %q", c.Note)
	}
}

// Unknown budget (0) fires no tier, even with huge usage reported.
func TestCheckLoRaBridgeUnknownBudgetSuppressed(t *testing.T) {
	srv := fakeBridge(t, 999999, 0, 1.0, 10)
	defer srv.Close()
	c := checkLoRaBridge(netProbeOpts{Timeout: 5 * time.Second, Chain: "lora", RPC: srv.URL})
	if !c.OK {
		t.Fatalf("unknown budget must not fail: %+v", c)
	}
	if strings.Contains(c.Note, "DUTY-CYCLE") {
		t.Fatalf("unknown budget must fire no tier: %q", c.Note)
	}
}

// SF outside 7-12 falls back to SF10 and is marked as an estimate.
func TestCheckLoRaBridgeSFEstimateMarked(t *testing.T) {
	srv := fakeBridge(t, 252000, 360000, 1.0, 99)
	defer srv.Close()
	c := checkLoRaBridge(netProbeOpts{Timeout: 5 * time.Second, Chain: "lora", RPC: srv.URL})
	if !strings.Contains(c.Note, "SF10 (estimate)") {
		t.Fatalf("estimate marking missing: %q", c.Note)
	}
	if !strings.Contains(c.Note, "DUTY-CYCLE WARNING") {
		t.Fatalf("70%% at fallback SF must warn: %q", c.Note)
	}
}

// D1 (resolved): the generic probeChain failure detail must not carry the
// bridge URL or host:port — it must match the redacted lora-bridge check.
func TestProbeChainRedactsBridgeURL(t *testing.T) {
	// Unreachable bridge: Height fails with a Go transport error that
	// embeds the full URL. The probe detail (what doctor/status print)
	// must contain neither the URL nor the host:port.
	b := lora.New(lora.Config{BaseURL: "http://127.0.0.1:9", Region: "EU868", Address: "devA", Timeout: time.Second})
	p := probeChain(context.Background(), b)
	if p.ok {
		t.Fatalf("unreachable bridge must not probe ok: %+v", p)
	}
	for _, leak := range []string{"127.0.0.1", "http://", ":9"} {
		if strings.Contains(p.detail, leak) {
			t.Fatalf("probe detail leaks %q: %q", leak, p.detail)
		}
	}
	if !strings.Contains(p.detail, "<endpoint>") {
		t.Fatalf("redacted detail must mark the endpoint: %q", p.detail)
	}
	if !strings.Contains(p.detail, "node/chain:") {
		t.Fatalf("detail shape must be preserved: %q", p.detail)
	}
}

func TestRedactProbeDetailUnit(t *testing.T) {
	cases := map[string]string{
		`node/chain: lora: bridge status: Get "http://127.0.0.1:18220/status": dial tcp 127.0.0.1:18220: connectex: refused`: "node/chain: lora: bridge status: Get \"<endpoint>\": dial tcp <endpoint>: connectex: refused",
		"address: lora: missing device address": "address: lora: missing device address",
		"ok":                                    "ok",
	}
	for in, want := range cases {
		if got := redactProbeDetail(in); got != want {
			t.Fatalf("redact(%q) = %q, want %q", in, got, want)
		}
	}
}

// A reachable bridge still probes ok with the plain "ok" detail.
func TestProbeChainReachableStillOK(t *testing.T) {
	srv := fakeBridge(t, 100, 36000, 1.0, 10)
	defer srv.Close()
	b := lora.New(lora.Config{BaseURL: srv.URL, Region: "EU868", Address: "devA"})
	p := probeChain(context.Background(), b)
	if !p.ok || p.detail != "ok" || p.address != "devA" || p.height != 9 {
		t.Fatalf("reachable probe wrong: %+v", p)
	}
}
