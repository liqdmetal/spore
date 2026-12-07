// Package lora carries exact E2 pointers over a LoRa radio via a local
// modem bridge. It is the pager-tier carrier of docs/CLOSE-FREE-ROUTING.md
// §1/§2: pointer-only over the air (74-byte PointerV1), bodies off-chain
// with a TTL (body compost), strict parsing, NO burn primitive (a LoRa
// transmission is immutable; compost is body-only), no delivery guarantee
// (a TX-only dongle transmits blind), and NO anchor claim.
//
// The radio itself is owned by an external modem bridge (SX126x-class
// hardware, or a Helium-like hotspot gateway) that serves a small HTTP API
// on localhost: /send, /recv, /status. This package is ONLY its client —
// no raw RF code lives here. The reference bridge implementing that contract
// (usable as a test fake and as the documented example) is in bridge.go;
// the wire contract is documented in docs/LORA_BRIDGE.md.
//
// A send is refused BEFORE transmission when the pointer is oversize /
// PointerV2 / sub-plan, or when the bridge's /status report shows the
// duty-cycle budget cannot fit another frame. The body is never sent over
// LoRa: only the 74-byte pointer rides the air, the body is fetched over IP
// from the relay/mailbox named in the pointer's off-air placement.
//
// Two hard refusals (never a downgrade, never a fragment):
//   - PointerV2 (106 B) is REFUSED — LoRa's airtime budget is the point of
//     this carrier, and V2 cannot fit reasonable plans.
//   - A regional plan whose maximum payload is below 74 B is REFUSED at
//     send time (the carrier never fragments a pointer across frames).
//
// Honest characteristics (docs/CARRIER_MATRIX.md): mana-free airtime cost
// (but strictly duty-cycle limited — per PointerAirtimeMS a 74 B pointer
// costs ~431 ms at SF9 and 780 ms at SF10, i.e. ~46-84 frames/hour at a
// 1% sub-band duty budget of 36,000 ms (~1,100-2,000/day sustained; a
// public network’s fair-use may lower the effective rate),
// minutes-scale latency (RX windows included), lossy best-effort delivery,
// and NO sender anonymity on air (LoRa addressing is link-local and
// visible to any receiver in range; only the pointer’s opaqueness
// protects content).
package lora

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
)

const (
	// PointerV1Size is the only pointer this carrier carries (74 B).
	PointerV1Size    = 74
	PointerV1Version = 1
	PointerReserved  = 0
	deadlineOffset   = 66

	// EncodedLen is the canonical base64 length of a V1 pointer (100 chars).
	EncodedLen = 100 // base64.StdEncoding.EncodedLen(PointerV1Size)

	// MinPlanPayload is the smallest regional maximum payload that can
	// carry a V1 pointer. Below this the carrier refuses (never fragments).
	MinPlanPayload = PointerV1Size
)

var (
	// ErrMalformedPayload rejects any pointer that is not exactly a
	// canonical V1 pointer (wrong length, version, reserved byte, or a
	// zero burn deadline).
	ErrMalformedPayload = errors.New("lora: malformed pointer payload")
	// ErrV2Refused rejects a PointerV2 that would not fit the airtime
	// budget. V2 is never silently degraded to V1 or fragmented.
	ErrV2Refused = errors.New("lora: PointerV2 refused (pager encodes V1 only)")
	// ErrPlanTooSmall rejects transmission when the configured regional
	// maximum payload is below the V1 pointer size.
	ErrPlanTooSmall = errors.New("lora: regional max payload below V1 pointer size (refusing, not fragmenting)")
	// ErrDeliveryNotGuaranteed rejects PostPayload when the bridge
	// connection is not configured as delivering (like Tron: a TX blind
	// model without a delivery claim must not be called "sent").
	ErrDeliveryNotGuaranteed = errors.New("lora: delivery not guaranteed by bridge configuration")
	// ErrDutyExhausted rejects a send before transmission when the bridge's
	// airtime report shows the remaining duty-cycle budget cannot fit one
	// more V1 frame. No bytes are handed to the bridge in this case.
	ErrDutyExhausted = errors.New("lora: duty-cycle budget exhausted (refusing before transmission)")
)

// CursorEvictedError reports that ListIncoming's cursor points at
// frames the bridge has evicted (retention cap or TTL expiry): those
// frames are gone and can never be delivered. OldestSeq is the first
// retained seq — the cursor to resync from. Callers resume at
// OldestSeq; chain.Watch does so automatically via ResyncCursor.
type CursorEvictedError struct {
	Cursor    uint64 // the stale cursor that was requested
	OldestSeq uint64 // first retained frame seq (resync from here)
}

func (e *CursorEvictedError) Error() string {
	return fmt.Sprintf("lora: cursor %d evicted by bridge retention (oldest retained seq %d); resync from %d",
		e.Cursor, e.OldestSeq, e.OldestSeq)
}

// ResyncCursor implements chain.CursorResyncer.
func (b *Backend) ResyncCursor(err error) (uint64, bool) {
	var evicted *CursorEvictedError
	if errors.As(err, &evicted) && evicted.OldestSeq > 0 {
		return evicted.OldestSeq, true
	}
	return 0, false
}

// Region ceilings pin the regional max payload (EU868/US915/AU868 class).
var regionCeilings = map[string]int{
	"EU868": 242,
	"US915": 242,
	"AU868": 242,
}

// RegionMaxPayload returns the ceiling for a region (0 if unknown).
func RegionMaxPayload(region string) int {
	return regionCeilings[strings.ToUpper(strings.TrimSpace(region))]
}

// AirtimeMS estimates LoRa time-on-air for one frame (Semtech airtime
// formula, BW 125 kHz, CR 4/5, 8-symbol preamble). It is an estimate for
// pre-flight duty checks, not a metrology claim: bridges report their own
// measured airtime in Status, and this only decides "could one more frame
// plausibly fit the remaining budget". SF outside 7-12 falls back to 10.
func AirtimeMS(payloadLen, sf int) float64 {
	if sf < 7 || sf > 12 {
		sf = 10
	}
	const bw = 125000.0 // Hz, the common LoRaWAN channel bandwidth
	tsym := float64(int(1)<<uint(sf)) / bw
	de := 0.0
	if sf >= 11 {
		de = 1 // low-data-rate optimization (125 kHz)
	}
	num := float64(8*payloadLen - 4*sf + 28 + 16)
	den := float64(4 * (sf - 2*int(de)))
	symbols := 8.0
	if num > 0 {
		ceil := float64(int(num / den))
		if float64(int(num/den))*den < num {
			ceil++
		}
		symbols += ceil * 5 // (CR=1 → 4/5) symbols per coded block
	}
	return (12.25 + symbols) * tsym * 1000 // 8 preamble + 4.25 fixed
}

// PointerAirtimeMS estimates the airtime of one canonical V1 pointer.
func PointerAirtimeMS(sf int) float64 { return AirtimeMS(PointerV1Size, sf) }

// Config configures the bridge client.
type Config struct {
	// Address is our device address (self-send filtering on receive).
	Address string
	// Region is the LoRa regional plan (EU868, US915, AU868). Required.
	Region string
	// MaxPayload overrides the regional ceiling (rare: duty-cycle SF
	// sub-bands). Effective max = min(MaxPayload, region ceiling).
	MaxPayload int
	// BaseURL is the modem bridge base URL (http://127.0.0.1:PORT).
	BaseURL    string
	HTTPClient *http.Client
	Timeout    time.Duration
	// DeliveryGuaranteed must be set when the bridge is configured to
	// confirm the frame reached air (ACK'd link or confirmed TX profile).
	// A blind TX-only bridge stays best-effort and this stays false.
	DeliveryGuaranteed bool
}

type clientError struct {
	Operation string
	Err       error
}

func (e *clientError) Error() string { return fmt.Sprintf("lora: bridge %s: %v", e.Operation, e.Err) }
func (e *clientError) Unwrap() error { return e.Err }

type Backend struct {
	cfg    Config
	client *http.Client
}

// New builds a carrier. cfg.Timeout defaults to 15s; cfg.HTTPClient
// defaults to a client with that timeout.
func New(cfg Config) *Backend {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: cfg.Timeout}
	}
	return &Backend{cfg: cfg, client: cfg.HTTPClient}
}

func (b *Backend) validateConfig() error {
	u, err := url.Parse(b.cfg.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return fmt.Errorf("lora: invalid bridge base URL %q", b.cfg.BaseURL)
	}
	if RegionMaxPayload(b.cfg.Region) == 0 {
		return fmt.Errorf("lora: unsupported region %q (want EU868|US915|AU868)", b.cfg.Region)
	}
	if b.cfg.MaxPayload < 0 {
		return errors.New("lora: negative max payload")
	}
	return nil
}

// Name returns "lora".
func (b *Backend) Name() string { return "lora" }

// Address returns our device address.
func (b *Backend) Address(context.Context) (string, error) {
	if strings.TrimSpace(b.cfg.Address) == "" {
		return "", errors.New("lora: missing device address")
	}
	return b.cfg.Address, nil
}

// maxPayload is the effective regional ceiling for THIS link.
func (b *Backend) maxPayload() int {
	ceiling := RegionMaxPayload(b.cfg.Region)
	if b.cfg.MaxPayload > 0 && b.cfg.MaxPayload < ceiling {
		return b.cfg.MaxPayload
	}
	return ceiling
}

// validPointer is the same V1 check as the other V1-only carriers: exact
// length, matching version byte, zero reserved byte, nonzero burn deadline
// (a pointer with no TTL is refused, which keeps body reaping honest).
func validPointer(p []byte) bool {
	if len(p) != PointerV1Size {
		return false
	}
	if p[0] != PointerV1Version || p[1] != PointerReserved {
		return false
	}
	return binary.LittleEndian.Uint64(p[deadlineOffset:deadlineOffset+8]) != 0
}

// EncodePointer encodes a V1 pointer as canonical padded base64 (100
// chars). It refuses V2 (even though V2 parses elsewhere), zero-deadline
// pointers, and anything that is not exactly a V1 pointer — plaintext can
// never ride the air.
func EncodePointer(pointer []byte) (string, error) {
	if len(pointer) == 106 && len(pointer) > 0 && pointer[0] == 2 {
		return "", fmt.Errorf("%w (got %d-byte v2)", ErrV2Refused, len(pointer))
	}
	if !validPointer(pointer) {
		return "", ErrMalformedPayload
	}
	return base64.StdEncoding.EncodeToString(pointer), nil
}

// ParsePointer accepts only canonical padded base64 of exactly a V1
// pointer. A V2-shaped payload is a distinct, explicit refusal; anything
// else malformed is ErrMalformedPayload.
func ParsePointer(s string) ([]byte, error) {
	if len(s) == base64.StdEncoding.EncodedLen(106) {
		if p, err := base64.StdEncoding.DecodeString(s); err == nil && len(p) == 106 && p[0] == 2 {
			return nil, ErrV2Refused
		}
	}
	if len(s) != EncodedLen {
		return nil, ErrMalformedPayload
	}
	p, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(p) != s || !validPointer(p) {
		return nil, ErrMalformedPayload
	}
	return p, nil
}

// Status is the bridge's airtime / duty-cycle / RX-window report.
type Status struct {
	AirtimeUsedMS    float64 `json:"airtime_used_ms"`
	AirtimeBudgetMS  float64 `json:"airtime_budget_ms"`
	DutyCyclePct     float64 `json:"duty_cycle_pct"`
	SpreadingFactor  int     `json:"sf"`
	ReceiveWindowSec int     `json:"rx_window_s"`
	Seq              uint64  `json:"seq"` // frame sequence counter (chain height)
}

// Status queries the bridge airtime/duty-cycle report (counts only — safe
// for doctor).
func (b *Backend) Status(ctx context.Context) (*Status, error) {
	if err := b.validateConfig(); err != nil {
		return nil, &clientError{Operation: "status", Err: err}
	}
	var st Status
	if err := b.get(ctx, "/status", &st); err != nil {
		return nil, &clientError{Operation: "status", Err: err}
	}
	return &st, nil
}

// ReceiveWindowSeconds is the bridge's RX window after each TX (Class-A
// style second receive slot), for batching schedulers.
func (b *Backend) ReceiveWindowSeconds(ctx context.Context) (int, error) {
	st, err := b.Status(ctx)
	if err != nil {
		return 0, err
	}
	return st.ReceiveWindowSec, nil
}

// Height is the bridge's frame sequence counter (its chain height).
func (b *Backend) Height(ctx context.Context) (uint64, error) {
	st, err := b.Status(ctx)
	if err != nil {
		return 0, err
	}
	return st.Seq, nil
}

// PostPayload transmits one V1 pointer through the bridge. The receipt is
// the bridge's send id (best-effort link identifier, NOT a chain txid and
// NOT a delivery guarantee).
func (b *Backend) PostPayload(ctx context.Context, to string, p chain.Payload, _ uint64) (chain.PostResult, error) {
	if err := b.validateConfig(); err != nil {
		return chain.PostResult{}, err
	}
	if strings.TrimSpace(to) == "" {
		return chain.PostResult{}, errors.New("lora: empty recipient")
	}
	if b.maxPayload() < MinPlanPayload {
		return chain.PostResult{}, fmt.Errorf("%w (max %d B in %s)", ErrPlanTooSmall, b.maxPayload(), b.cfg.Region)
	}
	if !b.cfg.DeliveryGuaranteed {
		return chain.PostResult{}, ErrDeliveryNotGuaranteed
	}
	enc, err := EncodePointer([]byte(p))
	if err != nil {
		return chain.PostResult{}, err
	}
	// Duty-cycle pre-flight: a budget-exhausted send is refused here,
	// before the bridge is asked to transmit anything. A bridge that
	// does not report a usable budget (zero) is treated as unknown,
	// not exhausted — the bridge itself still enforces its own limit
	// and answers 429 (see bridge.go).
	if st, serr := b.Status(ctx); serr != nil {
		return chain.PostResult{}, serr
	} else if st.AirtimeBudgetMS > 0 {
		est := PointerAirtimeMS(st.SpreadingFactor)
		if st.AirtimeUsedMS >= st.AirtimeBudgetMS || st.AirtimeUsedMS+est > st.AirtimeBudgetMS {
			return chain.PostResult{}, fmt.Errorf("%w (used %.0f/%.0f ms, one frame ~%.0f ms at SF%d)",
				ErrDutyExhausted, st.AirtimeUsedMS, st.AirtimeBudgetMS, est, st.SpreadingFactor)
		}
	}
	body := map[string]string{"to": to, "payload": enc, "from": b.cfg.Address}
	raw, err := json.Marshal(body)
	if err != nil {
		return chain.PostResult{}, err
	}
	var resp struct {
		TxID string `json:"txid"`
	}
	if err := b.post(ctx, "/send", bytes.NewReader(raw), &resp); err != nil {
		return chain.PostResult{}, err
	}
	if resp.TxID == "" {
		return chain.PostResult{}, fmt.Errorf("lora: bridge send missing txid")
	}
	return chain.PostResult{TxID: resp.TxID}, nil
}

// frame mirrors the bridge /recv wire shape the carrier needs.
type frame struct {
	ID      string `json:"id"`
	From    string `json:"from"`
	Payload string `json:"payload"` // canonical base64 V1 pointer
	Seq     uint64 `json:"seq"`
	SF      int    `json:"sf"`
	RSSI    int    `json:"rssi"`
}

// ListIncoming returns V1 pointer frames at or after the seq cursor,
// skipping self-sends and any non-pointer frames (other protocols sharing
// the channel). If the cursor points at evicted frames it returns a
// *CursorEvictedError (never a silently partial tail); resume from its
// OldestSeq.
func (b *Backend) ListIncoming(ctx context.Context, min uint64) ([]chain.Incoming, error) {
	if err := b.validateConfig(); err != nil {
		return nil, err
	}
	var v struct {
		Frames        []frame `json:"frames"`
		OldestSeq     uint64  `json:"oldest_seq"`
		CursorEvicted bool    `json:"cursor_evicted"`
	}
	if err := b.get(ctx, fmt.Sprintf("/recv?since=%d", min), &v); err != nil {
		return nil, err
	}
	if v.CursorEvicted {
		// The bridge evicted frames at or below min (retention cap or
		// TTL). Returning the retained-only tail as if it were
		// complete would silently skip the gap, so fail explicitly:
		// the caller resyncs from OldestSeq (chain.Watch does this
		// automatically via ResyncCursor).
		return nil, &CursorEvictedError{Cursor: min, OldestSeq: v.OldestSeq}
	}
	out := []chain.Incoming{}
	for _, f := range v.Frames {
		if f.Seq < min {
			continue
		}
		if b.cfg.Address != "" && f.From == b.cfg.Address {
			continue // never deliver our own TX back to ourselves
		}
		p, err := ParsePointer(f.Payload)
		if err != nil {
			continue // not a V1 pointer — some other protocol's frame
		}
		out = append(out, chain.Incoming{
			TxID:       f.ID,
			Sender:     f.From,
			Payload:    chain.Payload(p),
			ScanHeight: f.Seq,
			TopoHeight: int64(f.Seq),
		})
	}
	return out, nil
}

// --- HTTP plumbing (bounded, timeout'd, error-wrapped) ---

func (b *Backend) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.cfg.BaseURL+path, nil)
	if err != nil {
		return err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("bridge %s: status %d: %s", resp.Request.URL.Path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func (b *Backend) post(ctx context.Context, path string, body io.Reader, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("bridge %s: status %d: %s", resp.Request.URL.Path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}
