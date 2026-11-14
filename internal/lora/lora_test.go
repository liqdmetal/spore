package lora

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// mkPointer builds a canonical V1 pointer fixture.
func mkPointer(seed byte) []byte {
	p := make([]byte, PointerV1Size)
	p[0] = PointerV1Version
	for i := 2; i < 66; i++ {
		p[i] = seed + byte(i)
	}
	binary.LittleEndian.PutUint64(p[deadlineOffset:deadlineOffset+8], uint64(time.Now().Unix())+3600)
	return p
}

func TestEncodeParseRoundTrip(t *testing.T) {
	for seed := byte(1); seed < 4; seed++ {
		p := mkPointer(seed)
		enc, err := EncodePointer(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(enc) != 100 {
			t.Fatalf("encoded len = %d, want 100", len(enc))
		}
		got, err := ParsePointer(enc)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(p) {
			t.Fatalf("round trip mutated pointer for seed %d", seed)
		}
	}
}

func TestV2RefusedDistinctly(t *testing.T) {
	p := make([]byte, 106)
	p[0] = 2
	binary.LittleEndian.PutUint64(p[66:74], 9999999999)
	if _, err := EncodePointer(p); !errors.Is(err, ErrV2Refused) {
		t.Fatalf("encode v2 must refuse explicitly: %v", err)
	}
	// A 144-char base64 v2 blob must ALSO refuse distinctly (not generic malformed).
	v2enc := "" // build minimal valid v2 base64
	{
		raw := make([]byte, 106)
		raw[0] = 2
		binary.LittleEndian.PutUint64(raw[66:74], 9999999999)
		v2enc = b64(raw)
	}
	if _, err := ParsePointer(v2enc); !errors.Is(err, ErrV2Refused) {
		t.Fatalf("parse v2 must refuse explicitly: %v", err)
	}
}

func TestMalformedRefused(t *testing.T) {
	cases := map[string]string{
		"empty":         "",
		"short":         b64([]byte{1, 2, 3}),
		"zero deadline": b64(zeroDeadlinePointer()),
		"bad reserved":  b64(reservedPointer()),
		"non-canonical": nonCanonical(),
		"long-not-v2":   b64(make([]byte, 200)),
	}
	for name, s := range cases {
		if _, err := ParsePointer(s); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
		if _, err := EncodePointer([]byte(s)); err == nil && name == "zero deadline" {
			t.Fatalf("zero deadline pointer bytes must be rejected on encode attempt")
		}
		if _, err := EncodePointer([]byte{1, 2, 3}); err == nil {
			t.Fatal("short bytes must be rejected on encode")
		}
	}
}

func TestSubPlanRefusal(t *testing.T) {
	b := New(Config{BaseURL: "http://x", Region: "EU868", MaxPayload: 51, DeliveryGuaranteed: true})
	if _, err := b.PostPayload(context.Background(), "peer", mkPointer(1), 0); !errors.Is(err, ErrPlanTooSmall) {
		t.Fatalf("sub-74B plan must refuse: %v", err)
	}
	// Exactly 74 fits.
	b2 := New(Config{BaseURL: "http://x", Region: "US915", MaxPayload: MinPlanPayload})
	if got := b2.maxPayload(); got != MinPlanPayload {
		t.Fatalf("maxPayload = %d, want 74", got)
	}
	// A huge cap never exceeds the region ceiling.
	b3 := New(Config{BaseURL: "http://x", Region: "EU868", MaxPayload: 4096})
	if got := b3.maxPayload(); got != 242 {
		t.Fatalf("capped maxPayload = %d, want 242 (region ceiling)", got)
	}
}

func TestConfigErrors(t *testing.T) {
	b := New(Config{BaseURL: "://bad", Region: "EU868", DeliveryGuaranteed: true})
	if _, err := b.PostPayload(context.Background(), "peer", mkPointer(1), 0); err == nil {
		t.Fatal("bad bridge URL must fail")
	}
	b2 := New(Config{BaseURL: "http://x", Region: "MOON", DeliveryGuaranteed: true})
	if _, err := b2.PostPayload(context.Background(), "peer", mkPointer(1), 0); err == nil {
		t.Fatal("unknown region must fail")
	}
	b3 := New(Config{BaseURL: "http://x", Region: "EU868"})
	if _, err := b3.PostPayload(context.Background(), "peer", mkPointer(1), 0); !errors.Is(err, ErrDeliveryNotGuaranteed) {
		t.Fatalf("blind bridge must refuse as not delivery-guaranteed: %v", err)
	}
}

func TestBridgeSendReceiveStatus(t *testing.T) {
	p := mkPointer(9)
	enc, _ := EncodePointer(p)
	otherPtr := mkPointer(8)
	otherEnc, _ := EncodePointer(otherPtr)

	var sent map[string]string
	mux := http.NewServeMux()
	mux.HandleFunc("/send", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&sent)
		json.NewEncoder(w).Encode(map[string]string{"txid": "lora-send-1"})
	})
	mux.HandleFunc("/recv", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("since") != "7" {
			t.Errorf("since = %q, want 7", r.URL.Query().Get("since"))
		}
		json.NewEncoder(w).Encode(map[string]any{"frames": []map[string]any{
			{"id": "f1", "from": "peerA", "payload": enc, "seq": 7, "sf": 10, "rssi": -98},
			{"id": "f2", "from": "me", "payload": enc, "seq": 8},                // self — skip
			{"id": "f3", "from": "peerB", "payload": "not-a-pointer", "seq": 9}, // other protocol — skip
			{"id": "f4", "from": "peerC", "payload": otherEnc, "seq": 5},        // below cursor — skip
		}})
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"airtime_used_ms": 1800, "airtime_budget_ms": 36000,
			"duty_cycle_pct": 5.0, "sf": 10, "rx_window_s": 2, "seq": 11,
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	b := New(Config{BaseURL: srv.URL, Region: "EU868", Address: "me", DeliveryGuaranteed: true})
	res, err := b.PostPayload(context.Background(), "peerA", p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.TxID != "lora-send-1" || sent["payload"] != enc || sent["to"] != "peerA" {
		t.Fatalf("send wrong: %+v payload=%q", res, sent["payload"])
	}
	in, err := b.ListIncoming(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(in) != 1 || in[0].TxID != "f1" || string(in[0].Payload) != string(p) {
		t.Fatalf("unexpected incoming: %+v", in)
	}
	st, err := b.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.AirtimeUsedMS != 1800 || st.AirtimeBudgetMS != 36000 || st.SpreadingFactor != 10 || st.Seq != 11 {
		t.Fatalf("status wrong: %+v", st)
	}
	rw, err := b.ReceiveWindowSeconds(context.Background())
	if err != nil || rw != 2 {
		t.Fatalf("rx window = %d, want 2 (%v)", rw, err)
	}
	h, err := b.Height(context.Background())
	if err != nil || h != 11 {
		t.Fatalf("height = %d, want 11 (%v)", h, err)
	}
}

func TestBridgeErrors(t *testing.T) {
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "modem busy", http.StatusInternalServerError)
	}))
	defer srv500.Close()
	b := New(Config{BaseURL: srv500.URL, Region: "EU868", DeliveryGuaranteed: true})
	if _, err := b.PostPayload(context.Background(), "peer", mkPointer(1), 0); err == nil || !strings.Contains(err.Error(), "bridge") {
		t.Fatalf("500 must surface as a bridge error: %v", err)
	}
	if _, err := b.Status(context.Background()); err == nil {
		t.Fatal("status 500 must surface")
	}
	// Unreachable.
	b2 := New(Config{BaseURL: "http://127.0.0.1:9", Region: "EU868", Timeout: time.Second})
	if _, err := b2.Status(context.Background()); err == nil {
		t.Fatal("unreachable bridge must surface")
	}
	// Missing txid in response.
	srvEmpty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{})
	}))
	defer srvEmpty.Close()
	b3 := New(Config{BaseURL: srvEmpty.URL, Region: "EU868", DeliveryGuaranteed: true})
	if _, err := b3.PostPayload(context.Background(), "peer", mkPointer(1), 0); err == nil {
		t.Fatal("missing txid must error")
	}
	_ = fmt.Sprintf
}

// --- helpers (local, tiny) ---

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func zeroDeadlinePointer() []byte {
	p := make([]byte, PointerV1Size)
	p[0] = PointerV1Version
	binary.LittleEndian.PutUint64(p[deadlineOffset:deadlineOffset+8], 0)
	return p
}

func reservedPointer() []byte {
	p := mkPointer(3)
	p[1] = 1
	return p
}

func nonCanonical() string {
	// Pad variant of a valid encoding: canonical 100-char + '=' padding
	// (decodes fine, re-encode differs) must be rejected.
	p := mkPointer(5)
	enc := b64(p)
	return enc + "="
}

// D2 (resolved): pins the package comment's rate claim to the code.
// PointerAirtimeMS: SF9 431 ms, SF10 780 ms; a 1% sub-band budget is
// 36,000 ms/hour (BridgeStatus), so a sustained sender fits ~46-84
// pointers/hour (~1,100-2,000/day) — the old "60-100/day" figure was
// wrong by ~20x and conflated public-network fair-use.
func TestPointerAirtimeRateMath(t *testing.T) {
	if got := PointerAirtimeMS(9); math.Abs(got-431) > 5 {
		t.Fatalf("SF9 airtime = %v ms, comment says ~431", got)
	}
	if got := PointerAirtimeMS(10); math.Abs(got-780) > 5 {
		t.Fatalf("SF10 airtime = %v ms, comment says 780", got)
	}
	for sf, want := range map[int]float64{9: 83, 10: 46} {
		perHour := 36000.0 / PointerAirtimeMS(sf)
		if math.Abs(perHour-want) > 2 {
			t.Fatalf("SF%d sustained rate = %.1f/hr, want ~%v (comment: ~46-84/hr)", sf, perHour, want)
		}
		if perDay := perHour * 24; perDay < 1000 || perDay > 2200 {
			t.Fatalf("SF%d sustained rate = %.0f/day, comment says ~1,100-2,000", sf, perDay)
		}
	}
}
