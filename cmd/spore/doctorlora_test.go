package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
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

// fakeBridgeFull is a stateful bridge: /send stores the frame,
// /recv returns it — so the doctor round-trip probe can observe it.
// seen toggles whether /recv ever serves the sent frame (a real
// half-duplex radio typically cannot hear its own TX).
func fakeBridgeFull(t *testing.T, seen bool) *httptest.Server {
	t.Helper()
	var seq uint64 = 9
	var frames []map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"airtime_used_ms": 1800, "airtime_budget_ms": 36000,
			"duty_cycle_pct": 5.0, "sf": 10, "rx_window_s": 2, "seq": seq,
		})
	})
	mux.HandleFunc("/send", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seq++
		fid := fmt.Sprintf("frame-%d", seq)
		frames = append(frames, map[string]any{
			"id": fid, "from": req["from"], "to": req["to"],
			"payload": req["payload"], "seq": seq, "sf": 10, "rssi": -95,
		})
		_ = json.NewEncoder(w).Encode(map[string]any{"txid": fid})
	})
	mux.HandleFunc("/recv", func(w http.ResponseWriter, r *http.Request) {
		since := uint64(0)
		if s := r.URL.Query().Get("since"); s != "" {
			since, _ = strconv.ParseUint(s, 10, 64)
		}
		var out []map[string]any
		for _, f := range frames {
			if f["seq"].(uint64) >= since {
				out = append(out, f)
			}
		}
		if !seen {
			out = nil
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"frames": out, "oldest_seq": 1, "cursor_evicted": false,
		})
	})
	return httptest.NewServer(mux)
}

// TestCheckLoRaBridgeRoundTripVerified: the probe sends a test
// pointer and polls it back — the note says so, and nothing
// address-like leaks into the report.
func TestCheckLoRaBridgeRoundTripVerified(t *testing.T) {
	srv := fakeBridgeFull(t, true)
	defer srv.Close()
	o := netProbeOpts{Timeout: 5 * time.Second, Chain: "lora", RPC: srv.URL}
	c := checkLoRaBridge(o)
	if !c.OK {
		t.Fatalf("round-trip-verified bridge must be OK: %+v", c)
	}
	if !strings.Contains(c.Note, "round-trip verified") {
		t.Fatalf("note must report the verified round trip: %q", c.Note)
	}
	for _, leak := range []string{srv.URL, "doctor-selftest"} {
		if strings.Contains(c.Note, leak) {
			t.Fatalf("redaction leak: note contains %q: %q", leak, c.Note)
		}
	}
}

// TestCheckLoRaBridgeRoundTripUnobserved: send accepted but never
// heard back (half-duplex radio). The note says so honestly and
// the check stays OK — the send path itself already worked.
func TestCheckLoRaBridgeRoundTripUnobserved(t *testing.T) {
	srv := fakeBridgeFull(t, false)
	defer srv.Close()
	o := netProbeOpts{Timeout: 5 * time.Second, Chain: "lora", RPC: srv.URL}
	c := checkLoRaBridge(o)
	if !c.OK {
		t.Fatalf("unobserved loopback must stay OK: %+v", c)
	}
	if !strings.Contains(c.Note, "round-trip not observed") {
		t.Fatalf("note must report the missed loopback: %q", c.Note)
	}
}

// TestCheckLoRaBridgeSendRefused: a bridge that answers /status
// but refuses /send (the /status-only fake 404s it) degrades to a
// redacted probe note, never a run-killer.
func TestCheckLoRaBridgeSendRefused(t *testing.T) {
	srv := fakeBridge(t, 1800, 36000, 5.0, 10)
	defer srv.Close()
	o := netProbeOpts{Timeout: 5 * time.Second, Chain: "lora", RPC: srv.URL}
	c := checkLoRaBridge(o)
	if !c.OK {
		t.Fatalf("send-refused bridge must stay OK: %+v", c)
	}
	if !strings.Contains(c.Note, "round-trip probe: send refused") {
		t.Fatalf("note must report the refused probe: %q", c.Note)
	}
}
