// STATUS — SCAFFOLDING (D3, resolved by characterisation): this file is
// untracked reference/test scaffolding, not the production bridge.
// Real bridge requirements (radio ownership, seq persistence) are in
// docs/LORA_BRIDGE.md §11. See §10/D3 for the scaffolding-vs-real split.
package lora

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func mustBridge(t *testing.T, cfg BridgeConfig) (*Bridge, *httptest.Server) {
	t.Helper()
	b, err := NewBridgeE(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(b.Handler())
	t.Cleanup(srv.Close)
	return b, srv
}

func clientTo(srv *httptest.Server, addr string) *Backend {
	return New(Config{BaseURL: srv.URL, Region: "EU868", Address: addr, DeliveryGuaranteed: true})
}

// TestBridgeRoundTrip: A sends a pointer through the reference bridge, B
// receives exactly that pointer from /recv, A never receives its own send,
// and the body never rides the bridge — only the 74-byte pointer does.
func TestBridgeRoundTrip(t *testing.T) {
	bridge, srv := mustBridge(t, BridgeConfig{Region: "EU868"})
	alice, bob := clientTo(srv, "alice"), clientTo(srv, "bob")
	ctx := context.Background()

	p := mkPointer(42)
	res, err := alice.PostPayload(ctx, "bob", p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.TxID == "" {
		t.Fatal("missing txid")
	}
	if bridge.Sends() != 1 {
		t.Fatalf("sends = %d, want 1", bridge.Sends())
	}

	in, err := bob.ListIncoming(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(in) != 1 {
		t.Fatalf("bob received %d frames, want 1", len(in))
	}
	if string(in[0].Payload) != string(p) {
		t.Fatal("received pointer mutated in transit")
	}
	if in[0].Sender != "alice" {
		t.Fatalf("sender = %q, want alice", in[0].Sender)
	}
	// The frame on the wire is the canonical 100-char pointer encoding:
	// no plaintext body field exists anywhere in the bridge contract.
	enc, _ := EncodePointer(p)
	if len(enc) != EncodedLen {
		t.Fatalf("encoded pointer = %d chars, want %d", len(enc), EncodedLen)
	}

	// Self-send filtering: alice polling must not see her own frame.
	self, err := alice.ListIncoming(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range self {
		if f.TxID == res.TxID {
			t.Fatal("sender received its own frame")
		}
	}

	// Status advances: seq moved, airtime debited exactly one frame.
	st, err := bob.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Seq == 0 {
		t.Fatal("seq did not advance")
	}
	if st.AirtimeUsedMS <= 0 || st.AirtimeUsedMS > st.AirtimeBudgetMS {
		t.Fatalf("airtime used = %.0f of %.0f", st.AirtimeUsedMS, st.AirtimeBudgetMS)
	}
	if st.SpreadingFactor != 10 || st.DutyCyclePct != 1.0 || st.ReceiveWindowSec != 2 {
		t.Fatalf("status fields wrong: %+v", st)
	}

	// Inbound injection path: an "air" frame from a third party arrives
	// for bob above the cursor and is skipped below it.
	bridge.Enqueue("carol", enc)
	in, err = bob.ListIncoming(ctx, st.Seq+1)
	if err != nil {
		t.Fatal(err)
	}
	if len(in) != 1 || string(in[0].Payload) != string(p) {
		t.Fatalf("injected frame not delivered above cursor: %+v", in)
	}
	in, err = bob.ListIncoming(ctx, st.Seq+100)
	if err != nil {
		t.Fatal(err)
	}
	if len(in) != 0 {
		t.Fatalf("frames below cursor leaked: %+v", in)
	}
}

// TestBridgeOversizeRefusedBeforeTransmission: V2, oversize and malformed
// payloads never reach the bridge's airtime ledger and are never stored.
func TestBridgeOversizeRefusedBeforeTransmission(t *testing.T) {
	bridge, srv := mustBridge(t, BridgeConfig{Region: "EU868"})
	ctx := context.Background()
	b := clientTo(srv, "alice")

	v2 := make([]byte, 106)
	v2[0] = 2
	if _, err := b.PostPayload(ctx, "bob", v2, 0); !errors.Is(err, ErrV2Refused) {
		t.Fatalf("V2 must refuse distinctly: %v", err)
	}
	if _, err := b.PostPayload(ctx, "bob", make([]byte, 200), 0); err == nil {
		t.Fatal("200-byte body must refuse (body never rides LoRa)")
	}
	if bridge.Sends() != 0 {
		t.Fatalf("refused sends reached the bridge: sends = %d", bridge.Sends())
	}
	st, _ := b.Status(ctx)
	if st.AirtimeUsedMS != 0 || st.Seq != 0 {
		t.Fatalf("refused sends debited airtime: %+v", st)
	}

	// The bridge enforces the same rule if a client bypasses pre-flight.
	resp, err := http.Post(srv.URL+"/send", "application/json",
		strings.NewReader(`{"to":"bob","payload":"AAAA"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bridge oversize status = %d, want 400", resp.StatusCode)
	}
	if bridge.Sends() != 0 {
		t.Fatalf("bridge accepted a malformed payload: sends = %d", bridge.Sends())
	}
}

// TestDutyExhaustedRefusedBeforeTransmission: once the budget cannot fit
// another frame, both the client pre-flight and the bridge refuse — and
// no send is accepted or debited.
func TestDutyExhaustedRefusedBeforeTransmission(t *testing.T) {
	// Tiny budget: 1% of 1 minute = 600 ms — less than one SF10 frame.
	bridge, srv := mustBridge(t, BridgeConfig{Region: "EU868", BudgetWindow: time.Minute, SpreadingFactor: 10})
	ctx := context.Background()
	b := clientTo(srv, "alice")

	if _, err := b.PostPayload(ctx, "bob", mkPointer(1), 0); !errors.Is(err, ErrDutyExhausted) {
		t.Fatalf("first send must refuse as duty-exhausted: %v", err)
	}
	if bridge.Sends() != 0 {
		t.Fatalf("exhausted send reached the bridge: sends = %d", bridge.Sends())
	}

	// A status that reports an already-spent budget refuses client-side
	// even against a bridge the client never asked to transmit.
	spent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"airtime_used_ms": 36000, "airtime_budget_ms": 36000,
			"duty_cycle_pct": 1.0, "sf": 10, "rx_window_s": 2, "seq": 3,
		})
	}))
	defer spent.Close()
	full := New(Config{BaseURL: spent.URL, Region: "EU868", Address: "alice", DeliveryGuaranteed: true})
	if _, err := full.PostPayload(ctx, "bob", mkPointer(2), 0); !errors.Is(err, ErrDutyExhausted) {
		t.Fatalf("spent budget must refuse pre-flight: %v", err)
	}

	// And the bridge itself answers 429 when asked directly.
	bridge2, srv2 := mustBridge(t, BridgeConfig{Region: "EU868", BudgetWindow: time.Minute, SpreadingFactor: 10})
	_ = bridge2
	enc, _ := EncodePointer(mkPointer(3))
	resp, err := http.Post(srv2.URL+"/send", "application/json",
		strings.NewReader(`{"to":"bob","payload":"`+enc+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("bridge over-budget status = %d, want 429", resp.StatusCode)
	}
	if bridge2.Sends() != 0 {
		t.Fatalf("bridge transmitted over budget: sends = %d", bridge2.Sends())
	}
}

// TestBridgeStatusHonestWhenEmpty: a fresh bridge reports zero usage, a
// usable budget and a zero sequence — doctor can render this without
// special-casing.
func TestBridgeStatusHonestWhenEmpty(t *testing.T) {
	_, srv := mustBridge(t, BridgeConfig{Region: "US915", SpreadingFactor: 9, ReceiveWindowSec: 3})
	b := New(Config{BaseURL: srv.URL, Region: "US915", Address: "x"})
	st, err := b.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.AirtimeUsedMS != 0 || st.AirtimeBudgetMS != 36000 || st.Seq != 0 {
		t.Fatalf("fresh status wrong: %+v", st)
	}
	if st.SpreadingFactor != 9 || st.ReceiveWindowSec != 3 {
		t.Fatalf("status config wrong: %+v", st)
	}
	if got := PointerAirtimeMS(9); got <= 0 {
		t.Fatalf("SF9 airtime estimate = %.1f ms", got)
	}
	if got := PointerAirtimeMS(10); got <= PointerAirtimeMS(9) {
		t.Fatalf("airtime must grow with SF: SF9 %.1f SF10 %.1f", PointerAirtimeMS(9), got)
	}
}

// TestBridgeBadRegion: construction refuses unknown regions.
func TestBridgeBadRegion(t *testing.T) {
	if _, err := NewBridgeE(BridgeConfig{Region: "MOON"}); err == nil {
		t.Fatal("unknown region must fail at construction")
	}
}
