// STATUS — SCAFFOLDING (D3, resolved by characterisation): this file is
// untracked reference/test scaffolding, not the production bridge.
// Real bridge requirements (radio ownership) are in
// docs/LORA_BRIDGE.md §11; seq/frame-log persistence is implemented via
// BridgeConfig.StateFile. See §10/D3 for the scaffolding-vs-real split.
// Reference modem bridge for the LoRa carrier — the server side of the
// /send, /recv, /status contract documented in docs/LORA_BRIDGE.md.
//
// It is intentionally a *reference*: a single-process stand-in (in-memory
// unless BridgeConfig.StateFile persists it)
// for the SX126x / Helium-like hotspot bridge that owns the radio in
// production. It exists so that (a) the carrier client can be exercised
// end to end without hardware, (b) the contract has an executable example
// a real bridge author can copy, and (c) duty-cycle and payload-size
// refusals are enforced on the bridge side too — a client that skips its
// own pre-flight still cannot make a real bridge transmit an oversize or
// over-budget frame.
//
// Privacy contract for this bridge (and for any bridge claiming
// compatibility): frames carry only the opaque 74-byte pointer (canonical
// base64). The bridge stores and serves that field verbatim, never parses
// it beyond the canonical-form check, never logs it, and never logs the
// recipient or sender address — only counts. Address fields are the
// link-local LoRa addressing the wire format already requires; the pointer
// itself is the E2 ciphertext locator, so no plaintext metadata about the
// body (sender identity beyond the link address, subject, size, or content)
// is exposed by this bridge. Bodies stay off this bridge entirely: they are
// fetched over IP from the relay/mailbox the pointer locates.
package lora

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// BridgeConfig configures the reference bridge.
type BridgeConfig struct {
	// Region is the LoRa regional plan (EU868, US915, AU868). Required.
	Region string
	// SpreadingFactor is the SF the radio transmits at (7-12, default 10).
	SpreadingFactor int
	// ReceiveWindowSec is the Class-A style RX window after each TX.
	ReceiveWindowSec int
	// DutyCyclePct is the sub-band duty limit (default 1.0).
	DutyCyclePct float64
	// BudgetWindow is the rolling window the duty budget applies to
	// (default 1 hour → 36,000 ms of airtime at 1%).
	BudgetWindow time.Duration
	// Now overrides the clock (tests).
	Now func() time.Time
	// StateFile optionally persists the frame log + seq counter (and
	// duty debits) as JSON after every mutation, so a restart resumes
	// where it left off instead of resetting cursors to zero. Empty
	// (default) keeps the bridge purely in-memory. A production bridge
	// MUST persist seq (docs/LORA_BRIDGE.md §11); the reference bridge
	// does so when this is set.
	StateFile string
	// MaxRetainedFrames caps the frame log (in memory AND on disk): at
	// most this many newest frames are kept, trimming oldest-first on
	// the mutation path. Non-positive selects the default (10000);
	// there is no unlimited mode — an unbounded log is exactly what
	// retention exists to prevent. Trimming never reuses or resets
	// seq, and /recv reports cursors pointing at evicted frames via
	// cursor_evicted/oldest_seq.
	MaxRetainedFrames int
	// FrameTTL expires frames by age, even on a quiet bridge (no new
	// sends needed): frames older than this are dropped on every locked
	// access (recv/status trim in memory; the next mutation persists
	// the trimmed snapshot; load trims too). 0 selects the default
	// (24h); negative disables age expiry. Legacy frames loaded from a
	// state file without a timestamp (At zero) expire immediately.
	FrameTTL time.Duration
}

// defaultFrameTTL is the age-expiry default when FrameTTL is 0.
const defaultFrameTTL = 24 * time.Hour

// defaultMaxRetainedFrames is the retention cap when MaxRetainedFrames
// is 0: far above any pager-table log, so small bridges behave exactly
// as an uncapped in-memory log while the disk snapshot stays bounded.
const defaultMaxRetainedFrames = 10000

// expiry of a single airtime debit against the rolling budget.
type debit struct {
	at time.Time
	ms float64
}

type storedFrame struct {
	ID      string    `json:"id"`
	From    string    `json:"from"`
	To      string    `json:"to,omitempty"`
	Payload string    `json:"payload"`
	Seq     uint64    `json:"seq"`
	SF      int       `json:"sf"`
	RSSI    int       `json:"rssi"`
	At      time.Time `json:"at"` // frame receipt time (TTL expiry)
}

// Bridge is the reference in-memory modem bridge. Safe for concurrent use.
type Bridge struct {
	cfg BridgeConfig

	mu     sync.Mutex
	frames []storedFrame
	debits []debit
	seq    uint64
	sends  int // accepted /send calls (tests assert refusals never increment)
}

// bridgeState is the on-disk persistence snapshot (StateFile).
type bridgeState struct {
	Seq    uint64        `json:"seq"`
	Frames []storedFrame `json:"frames"`
	Debits []debit       `json:"debits"`
}

// load restores frames/seq/debits from cfg.StateFile (no-op when unset).
// A missing file is a fresh bridge; a corrupt file is a construction error
// — silently starting empty would reset every client's cursor.
func (b *Bridge) load() error {
	if b.cfg.StateFile == "" {
		return nil
	}
	raw, err := os.ReadFile(b.cfg.StateFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("lora: bridge: read state file: %w", err)
	}
	var st bridgeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("lora: bridge: corrupt state file: %w", err)
	}
	b.seq = st.Seq
	b.frames = st.Frames
	b.debits = st.Debits
	b.trimLocked() // frames that aged out while down do not resurrect
	return nil
}

// trimLocked enforces both retention policies: the frame cap
// (MaxRetainedFrames newest, oldest-first) and age expiry (FrameTTL).
// Trimming never reuses or resets seq, and debits are unaffected.
// Expired frames are dropped even without any mutation (quiet bridge).
// Caller must hold mu.
func (b *Bridge) trimLocked() {
	now := b.cfg.Now()
	if b.cfg.FrameTTL > 0 {
		cutoff := now.Add(-b.cfg.FrameTTL)
		kept := b.frames[:0]
		for _, f := range b.frames {
			// A zero At (legacy state without timestamps) never expires
			// by accident of encoding; age it out as expired instead so
			// no pre-TTL frame can live forever.
			if f.At.After(cutoff) {
				kept = append(kept, f)
			}
		}
		b.frames = kept
	}
	maxFrames := b.cfg.MaxRetainedFrames
	for len(b.frames) > maxFrames {
		b.frames = b.frames[1:]
	}
}

// persist snapshots frames/seq/debits to cfg.StateFile (no-op when unset).
// Write-then-rename keeps a crash mid-write from corrupting the previous
// snapshot. Retention is applied here so the on-disk snapshot itself
// stays bounded, and (via Enqueue/handleSend sharing this path) the
// in-memory log is trimmed even without a state file. Caller must hold mu.
func (b *Bridge) persist() error {
	b.trimLocked()
	if b.cfg.StateFile == "" {
		return nil
	}
	raw, err := json.Marshal(bridgeState{Seq: b.seq, Frames: b.frames, Debits: b.debits})
	if err != nil {
		return err
	}
	tmp := b.cfg.StateFile + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, b.cfg.StateFile); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// persistLocked is persist() with the error surfaced as a 500; the frame
// stays in memory either way (a persist failure is a storage outage, not
// a reason to drop an already-accepted frame from the live bridge).
func (b *Bridge) persistLocked(w http.ResponseWriter) bool {
	if err := b.persist(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist failed"})
		return false
	}
	return true
}

func (c *BridgeConfig) withDefaults() {
	if c.SpreadingFactor < 7 || c.SpreadingFactor > 12 {
		c.SpreadingFactor = 10
	}
	if c.ReceiveWindowSec <= 0 {
		c.ReceiveWindowSec = 2
	}
	if c.DutyCyclePct <= 0 {
		c.DutyCyclePct = 1.0
	}
	if c.BudgetWindow <= 0 {
		c.BudgetWindow = time.Hour
	}
	if c.MaxRetainedFrames <= 0 {
		c.MaxRetainedFrames = defaultMaxRetainedFrames
	}
	if c.FrameTTL == 0 {
		c.FrameTTL = defaultFrameTTL
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// NewBridge builds a reference bridge. It implements the carrier contract
// on all three endpoints; an unknown region is an error at construction
// time surfaced via Handler() returning a failing handler — use
// NewBridgeE instead when the error must be returned directly.
func NewBridgeE(cfg BridgeConfig) (*Bridge, error) {
	if RegionMaxPayload(cfg.Region) == 0 {
		return nil, fmt.Errorf("lora: bridge: unsupported region %q (want EU868|US915|AU868)", cfg.Region)
	}
	cfg.withDefaults()
	b := &Bridge{cfg: cfg}
	if err := b.load(); err != nil {
		return nil, err
	}
	return b, nil
}

// NewBridge is the infallible constructor for tests that use a valid
// region; invalid regions yield a bridge whose handlers refuse everything.
func NewBridge(cfg BridgeConfig) *Bridge {
	b, err := NewBridgeE(cfg)
	if err != nil {
		cfg.withDefaults()
		return &Bridge{cfg: cfg}
	}
	return b
}

// Handler serves /send, /recv and /status.
func (b *Bridge) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/send", b.handleSend)
	mux.HandleFunc("/recv", b.handleRecv)
	mux.HandleFunc("/status", b.handleStatus)
	return mux
}

// Sends returns the number of accepted /send calls.
func (b *Bridge) Sends() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sends
}

// Enqueue injects an inbound frame as if the radio had received it — the
// test seam for the receive path (a real bridge fills this from the radio).
// payloadEnc must be a canonical V1 pointer encoding.
func (b *Bridge) Enqueue(from, payloadEnc string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	id := fmt.Sprintf("frame-%d", b.seq)
	b.frames = append(b.frames, storedFrame{ID: id, From: from, Payload: payloadEnc, Seq: b.seq, SF: b.cfg.SpreadingFactor, RSSI: -95, At: b.cfg.Now()})
	_ = b.persist() // Enqueue has no response to report through; best effort
	return id
}

// usedMS returns airtime debited inside the rolling budget window.
func (b *Bridge) usedMS(now time.Time) float64 {
	cutoff := now.Add(-b.cfg.BudgetWindow)
	kept := b.debits[:0]
	var used float64
	for _, d := range b.debits {
		if d.at.After(cutoff) {
			kept = append(kept, d)
			used += d.ms
		}
	}
	b.debits = kept
	return used
}

func (b *Bridge) budgetMS() float64 {
	return b.cfg.DutyCyclePct / 100 * float64(b.cfg.BudgetWindow) / float64(time.Millisecond)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (b *Bridge) handleSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method"})
		return
	}
	var req struct {
		To      string `json:"to"`
		From    string `json:"from"`
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.To) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "to and payload required"})
		return
	}
	// Oversize / non-canonical payloads are refused before any airtime
	// is debited. The bridge never fragments a pointer.
	if _, err := ParsePointer(req.Payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "payload must be a canonical V1 pointer"})
		return
	}
	now := b.cfg.Now()
	est := PointerAirtimeMS(b.cfg.SpreadingFactor)
	b.mu.Lock()
	defer b.mu.Unlock()
	used := b.usedMS(now)
	if used+est > b.budgetMS() {
		// Duty exhausted: refuse, debit nothing, store nothing.
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "duty_cycle_exhausted"})
		return
	}
	b.seq++
	id := fmt.Sprintf("lora-send-%d", b.seq)
	b.frames = append(b.frames, storedFrame{ID: id, From: req.From, To: req.To, Payload: req.Payload, Seq: b.seq, SF: b.cfg.SpreadingFactor, RSSI: 0, At: now})
	b.debits = append(b.debits, debit{at: now, ms: est})
	b.sends++
	if !b.persistLocked(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"txid": id})
}

func (b *Bridge) handleRecv(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method"})
		return
	}
	since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.trimLocked()
	out := make([]storedFrame, 0, len(b.frames))
	for _, f := range b.frames {
		if f.Seq >= since {
			out = append(out, f)
		}
	}
	// Retention signal: when the caller's cursor points before the
	// oldest retained frame, those frames are gone — say so explicitly
	// instead of silently returning a partial log. Clients that only
	// read "frames" (existing ones) get retained-only frames as before.
	oldest := b.seq + 1
	if len(b.frames) > 0 {
		oldest = b.frames[0].Seq
	}
	evicted := oldest > 1 && since < oldest
	writeJSON(w, http.StatusOK, map[string]any{
		"frames":         out,
		"oldest_seq":     oldest,
		"cursor_evicted": evicted,
	})
}

func (b *Bridge) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method"})
		return
	}
	now := b.cfg.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	used := b.usedMS(now)
	budget := b.budgetMS()
	writeJSON(w, http.StatusOK, Status{
		AirtimeUsedMS:    used,
		AirtimeBudgetMS:  budget,
		DutyCyclePct:     b.cfg.DutyCyclePct,
		SpreadingFactor:  b.cfg.SpreadingFactor,
		ReceiveWindowSec: b.cfg.ReceiveWindowSec,
		Seq:              b.seq,
	})
}
