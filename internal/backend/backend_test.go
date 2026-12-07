package backend

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestLoRaBuildAndSupported: the lora case builds behind the generic seam
// (bridge URL from -base-url or -rpc fallback) and is listed as supported.
func TestLoRaBuildAndSupported(t *testing.T) {
	supported := false
	for _, s := range Supported() {
		if s == "lora" {
			supported = true
		}
	}
	if !supported {
		t.Fatalf("Supported() missing lora: %v", Supported())
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			_, _ = w.Write([]byte(`{"airtime_used_ms":0,"airtime_budget_ms":36000,"duty_cycle_pct":1,"sf":10,"rx_window_s":2,"seq":5}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// -base-url path (e2 carrier).
	c, err := Build(context.Background(), ChainConfig{Type: "lora", Network: "EU868", BaseURL: srv.URL, Address: "devA", DeliveryGuaranteed: true})
	if err != nil || c.Name() != "lora" {
		t.Fatalf("lora build via base-url: c=%v err=%v", c, err)
	}
	// -rpc fallback path (status/doctor probe).
	c2, err := Build(context.Background(), ChainConfig{Type: "lora", Network: "EU868", RPC: srv.URL, Address: "devA", DeliveryGuaranteed: true})
	if err != nil || c2.Name() != "lora" {
		t.Fatalf("lora build via rpc fallback: c=%v err=%v", c2, err)
	}
	h, err := c2.Height(context.Background())
	if err != nil || h != 5 {
		t.Fatalf("height via seam = %d, want 5 (%v)", h, err)
	}
	addr, err := c2.Address(context.Background())
	if err != nil || addr != "devA" {
		t.Fatalf("address via seam = %q (%v)", addr, err)
	}
}
