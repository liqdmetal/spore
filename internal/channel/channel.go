// Package channel is the group-communication layer for compost: an IRC-style
// channel box that relays TTL-bounded lines and tracks presence. The box is a
// rendezvous point only — it never holds a channel key, so it can store a
// private room's ciphertext without ever being able to read it.
//
// Three tiers live here, matching the design:
//
//	unicast        (session pkg) per-message ECDH — nothing in this package
//	private room   members seal each line under a shared channel key Kc;
//	               the box relays ciphertext it cannot read.
//	public room    lines are plaintext; anyone connected can read while live.
//
// Privacy is enforced by encryption (at the endpoints), NOT by the box
// deciding who may read — the box relays both kinds and TTL-reaps them. Access
// control to the key is out of the box's scope (that is the DERO-signature +
// membership layer).
//
// A channel's "online" state is the box's presence list: members heartbeat and
// stale entries are evicted. Presence necessarily lives on the always-on box —
// you cannot learn if an offline peer's own daemon is up (it is the thing that
// would answer).
package channel

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"

	"github.com/liqdmetal/spore/internal/crypto"
)

// Line is one message as stored/relayed by the box.
type Line struct {
	Channel string `json:"channel"`
	Seq     uint64 `json:"seq"`
	TS      int64  `json:"ts"` // unix ms
	Sender  string `json:"sender"`
	Private bool   `json:"private"`
	// Data is the XChaCha20 ciphertext (Private=true) or raw UTF-8 (false).
	Data []byte `json:"data"`
}

// Presence is one member's last heartbeat.
type Presence struct {
	Channel string `json:"channel"`
	Addr    string `json:"addr"`
	TS      int64  `json:"ts"` // unix ms
}

// BoxConfig bounds how long the box keeps lines / presence AND how big the
// box may grow (audit M3: unbounded rooms/presence/data = memory + I/O DoS).
type BoxConfig struct {
	LineTTL     time.Duration // how long lines survive
	PresenceTTL time.Duration // how long a member is "online" without heartbeat
	ReapEvery   time.Duration // reaper cadence
	// 0 = the shipped default; NEGATIVE = unbounded, the same convention
	// every other cap below uses. NewBox used to coerce any value <= 0 to
	// 2000, so an operator asking for an unbounded room got a silent 2000-
	// line cap and no surface said which cap was applied.
	MaxLines int // per-channel ring cap (0 = default, negative = unbounded)
	// MaxPollBytes caps what ONE poll RESPONSE may cost on the wire,
	// independent of how much the box keeps.
	// box keeps. MaxLines bounds the box's memory; without this a single
	// request still read (and serialized) the whole room, so one full room cost
	// every client the entire room on every poll. Derived from MaxDataLen so the
	// page cannot drift from the payload unit the box already enforces.
	MaxPollBytes int // bytes per poll response (0 = derive, negative = unlimited)
	// DoS caps (0 = default, negative = unlimited):
	MaxRooms     int           // total number of channels the box will create
	MaxPresence  int           // presence entries per channel
	MaxDataLen   int           // bytes per line payload
	MaxSenderLen int           // bytes per sender string
	MaxAddrLen   int           // bytes per presence addr
	MaxNameLen   int           // bytes per channel name
	MaxSaveEvery time.Duration // min interval between full-state saves (I/O amplification guard)
}

// Box is a channel relay server. Thread-safe.
type Box struct {
	mu       sync.Mutex
	cfg      BoxConfig
	channels map[string]*room
	done     chan struct{}
	stopOnce sync.Once
	dir      string    // optional persistence dir; empty = in-memory only
	lastSave time.Time // last full-state save (I/O amplification guard)
	// loadReport states what the persisted snapshot had to drop to fit
	// this box's caps. It is recorded rather than logged inside loadBox so
	// the caller (and a test) can read the numbers instead of scraping log output.
	loadReport LoadReport
	// reap history, so a channel box in the same shape as the two serve
	// daemons can be watched by the same continuity check. The count Reap
	// already computed used to be thrown away by reaperLoop, which made a
	// box whose composter died indistinguishable from a box with nothing to
	// rot — the failure mode the watchdog was written for.
	reapPasses      uint64
	reapRemoved     uint64
	lastReapPass    int64 // unix nanos; 0 = no pass has completed
	lastReapRemoved int64
	reapReclaimed   uint64
	lastReclaimed   int64
	// seqFloor preserves a reclaimed channel's sequence high-water mark so a
	// recreated room does not restart at 1 and blind a client holding a cursor
	// from the room's earlier incarnation. Bounded by MaxRooms: a floor table
	// that grew without bound would be the same unbounded memory the room cap
	// exists to prevent, one field over. seqOrder is the FIFO that keeps that
	// table bounded: insertion order, oldest evicted first, so eviction is a
	// stated rule rather than a map-iteration coin toss.
	seqFloor map[string]uint64
	seqOrder []string
}

type room struct {
	lines      []Line
	nextSeq    uint64
	presence   map[string]int64 // addr -> last heartbeat unix ms
	lastPruned time.Time
}

// Defaults for the DoS caps (audit M3).
const (
	DefaultMaxRooms     = 256
	DefaultMaxPresence  = 512
	DefaultMaxDataLen   = 4096
	DefaultMaxSenderLen = 128
	DefaultMaxAddrLen   = 128
	DefaultMaxNameLen   = 128
	DefaultMaxLines     = 2000
	DefaultMaxSaveEvery = 5 * time.Second
	// DefaultMaxPollLines is the page size a poll returns in units of line
	// payloads. The byte ceiling is this times MaxDataLen, so a page can never
	// be more than this many full-size payloads however MaxDataLen is tuned.
	DefaultMaxPollLines = 64
)

// NewBox builds an empty channel box. Reaper starts in the background.
func NewBox(cfg BoxConfig) *Box {
	if cfg.LineTTL <= 0 {
		cfg.LineTTL = 15 * time.Minute
	}
	if cfg.PresenceTTL <= 0 {
		cfg.PresenceTTL = time.Minute
	}
	if cfg.ReapEvery <= 0 {
		cfg.ReapEvery = 30 * time.Second
	}
	// Only 0 means "use the default". A negative MaxLines is the documented
	// way to ask for an unbounded room, and both enforcement sites already
	// read `> 0` before capping, so coercing it here was the one place that
	// erased the request.
	if cfg.MaxLines == 0 {
		cfg.MaxLines = DefaultMaxLines
	}
	// DoS cap defaults (0 = use default; negative = unlimited).
	if cfg.MaxRooms == 0 {
		cfg.MaxRooms = DefaultMaxRooms
	}
	if cfg.MaxPresence == 0 {
		cfg.MaxPresence = DefaultMaxPresence
	}
	if cfg.MaxDataLen == 0 {
		cfg.MaxDataLen = DefaultMaxDataLen
	}
	if cfg.MaxSenderLen == 0 {
		cfg.MaxSenderLen = DefaultMaxSenderLen
	}
	if cfg.MaxAddrLen == 0 {
		cfg.MaxAddrLen = DefaultMaxAddrLen
	}
	if cfg.MaxNameLen == 0 {
		cfg.MaxNameLen = DefaultMaxNameLen
	}
	if cfg.MaxSaveEvery == 0 {
		cfg.MaxSaveEvery = DefaultMaxSaveEvery
	}
	// DoS cap: what one poll may emit. 0 = derive from MaxDataLen; negative =
	// unlimited. Derived rather than picked so a page is always a stated number
	// of full-size payloads.
	if cfg.MaxPollBytes == 0 {
		cfg.MaxPollBytes = DefaultMaxPollLines * cfg.MaxDataLen
	}
	b := &Box{cfg: cfg, channels: map[string]*room{}, seqFloor: map[string]uint64{},
		done: make(chan struct{})}
	go b.reaperLoop()
	return b
}

// NewPersistentBox builds a channel box that persists rooms to dir, so lines
// survive process restarts (still honoring LineTTL for rot). Loads existing
// state on startup. Presence is never persisted (it is live-only).
func NewPersistentBox(cfg BoxConfig, dir string) (*Box, error) {
	b := NewBox(cfg)
	b.dir = dir
	if err := b.load(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Box) savePath() string  { return b.dir + "/channels.json" }
func (b *Box) saveLocked() error { return saveBox(b) }
func (b *Box) load() error       { return loadBox(b) }

func (b *Box) reaperLoop() {
	t := time.NewTicker(b.cfg.ReapEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			// Reap records the pass itself now, so the box can be asked what
			// its composter has done instead of that number dying here.
			b.Reap(time.Now())
		case <-b.done:
			return
		}
	}
}

// Stop halts the reaper and, for a persistent box, flushes any state not yet
// written (the MaxSaveEvery throttle may have deferred it). A graceful
// shutdown therefore never drops lines that were accepted; only a hard crash
// within MaxSaveEvery of the last save can lose the trailing window — that is
// the accepted trade of the I/O-amplification guard (audit M3). Idempotent.
// LoadReport states what the persisted snapshot had to drop to fit this box's
// caps when it was opened. The zero value means loading dropped nothing.
//
// A count nobody displays is the same defect as a guard nobody calls, so the
// numbers are readable here and logged at startup by the channel command.
func (b *Box) LoadReport() LoadReport {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.loadReport
}

// ReapStats is this box's compost history, deliberately in the same shape the
// peerstore reaper reports so one watchdog reads all three daemons instead of
// one rule per daemon.
type ReapStats struct {
	// Passes advances even when a pass removes nothing — a frozen value means
	// the composter is not running, which is the whole point of reading it.
	Passes      uint64
	Removed     uint64
	LastPass    time.Time // zero = no pass has completed yet
	LastRemoved int64
	// Reclaimed counts rooms the composter released. A room with no lines and
	// no live presence holds a slot in a map capped by MaxRooms, so a box that
	// never reclaims one can be filled with 256 empty rooms once and refuse a
	// new channel forever — a permanent brick that no amount of waiting fixes.
	// Counted separately from Removed because a pass can release rooms while
	// removing no lines, and those are different facts about the composter.
	Reclaimed     uint64
	LastReclaimed int64
	Every         time.Duration
}

// ReapStats reports the compost loop's progress. A channel box that stops
// reaping keeps every line past its TTL in memory and on disk, so "rooms
// compost after linettl" becomes false with no other signal.
func (b *Box) ReapStats() ReapStats {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := ReapStats{
		Passes:        b.reapPasses,
		Removed:       b.reapRemoved,
		LastRemoved:   b.lastReapRemoved,
		Reclaimed:     b.reapReclaimed,
		LastReclaimed: b.lastReclaimed,
		Every:         b.cfg.ReapEvery,
	}
	// Only map the stored nanos when a pass has actually run, so a never-run
	// reaper reports a genuinely zero LastPass and the heartbeat keys off
	// IsZero instead of a 1970 timestamp.
	if b.lastReapPass != 0 {
		st.LastPass = time.Unix(0, b.lastReapPass)
	}
	return st
}

// LineRetention returns the line TTL this box WILL enforce, which is not always
// the one the caller asked for.
//
// MEASURED 2026-12-10 on DESKTOP-V52NF2O by driving NewBox directly:
//
//	requested=0s        enforced=15m0s     coerced
//	requested=-1h0m0s   enforced=15m0s     coerced
//	requested=15m0s     enforced=15m0s
//	requested=168h0m0s  enforced=168h0m0s
//
// NewBox replaces any LineTTL <= 0 with 15 minutes, so "never rot" is not
// expressible on this surface -- and the same-looking mailbox flag, -log-ttl,
// DOES accept 0 as "keep for ever". Both announce lines printed the REQUESTED
// value, so `spore channel -linettl 0` said "lines rot after 0s" while the box
// rotted them after 15 minutes: a retention surface stating a policy that is
// not in force, on the one feature whose whole claim is that lines compost on a
// stated schedule (roadmap P0-5, audit H5). Reading the effective value from
// here is what lets a caller announce what it enforces.
//
// The guard in pruneLocked (`if cfg.LineTTL <= 0 { return 0 }`) is therefore
// unreachable through NewBox: by the time a room is pruned, the coercion has
// already replaced the value. It is left in place because pruneLocked is also
// the only defence if a future caller hands a room a config that never went
// through NewBox -- but nothing measures it, and it is not what stops rot.
func (b *Box) LineRetention() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg.LineTTL
}

// PresenceRetention is LineRetention for the presence window, which NewBox
// coerces the same way (<= 0 becomes 1 minute).
func (b *Box) PresenceRetention() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg.PresenceTTL
}

func (b *Box) Stop() {
	b.mu.Lock()
	if b.dir != "" {
		_ = b.saveLocked() // best-effort final flush
	}
	b.mu.Unlock()
	b.stopOnce.Do(func() { close(b.done) })
}

// withinName reports whether a channel name is inside the configured bound.
// One predicate for every write path so the two cannot drift apart.
func (b *Box) withinName(name string) bool {
	return b.cfg.MaxNameLen <= 0 || len(name) <= b.cfg.MaxNameLen
}

// withinAddr reports whether a presence addr is inside the configured bound.
func (b *Box) withinAddr(addr string) bool {
	return b.cfg.MaxAddrLen <= 0 || len(addr) <= b.cfg.MaxAddrLen
}

func (b *Box) room(name string) (*room, error) {
	if !b.withinName(name) {
		return nil, fmt.Errorf("channel: channel name too long (%d > %d)", len(name), b.cfg.MaxNameLen)
	}
	r, ok := b.channels[name]
	if ok {
		return r, nil
	}
	if b.cfg.MaxRooms > 0 && len(b.channels) >= b.cfg.MaxRooms {
		return nil, fmt.Errorf("channel: room limit (%d) exceeded — no new rooms", b.cfg.MaxRooms)
	}
	r = &room{nextSeq: 1, presence: map[string]int64{}}
	// A channel that was reclaimed and is being recreated inherits its sequence
	// high-water mark. Restarting at 1 would leave a client holding a cursor
	// from the earlier incarnation stranded: it polls after=N and every new
	// line arrives with a seq it has already passed, so the room looks silent
	// to that client while looking healthy to everyone else.
	if floor, ok := b.seqFloor[name]; ok && floor > 1 {
		r.nextSeq = floor
		b.forgetFloorLocked(name)
	}
	b.channels[name] = r
	return r, nil
}

// forgetFloorLocked drops one entry from the bounded floor table. Caller holds
// b.mu.
func (b *Box) forgetFloorLocked(name string) {
	delete(b.seqFloor, name)
	for i, key := range b.seqOrder {
		if key == name {
			b.seqOrder = append(b.seqOrder[:i], b.seqOrder[i+1:]...)
			return
		}
	}
}

func (b *Box) existingRoom(name string) *room {
	return b.channels[name]
}

// Post appends a line (pre-sealed by the sender if private) and returns it
// with its assigned seq/ts. Sender and data are bounded (DoS caps).
func (b *Box) Post(ch string, sender string, private bool, data []byte) (Line, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cfg.MaxSenderLen > 0 && len(sender) > b.cfg.MaxSenderLen {
		return Line{}, fmt.Errorf("channel: sender too long (%d > %d)", len(sender), b.cfg.MaxSenderLen)
	}
	if b.cfg.MaxDataLen > 0 && len(data) > b.cfg.MaxDataLen {
		return Line{}, fmt.Errorf("channel: data too long (%d > %d)", len(data), b.cfg.MaxDataLen)
	}
	r, err := b.room(ch)
	if err != nil {
		return Line{}, err
	}
	now := time.Now()
	r.pruneLocked(now, b.cfg)
	ln := Line{Channel: ch, Seq: r.nextSeq, TS: now.UnixMilli(), Sender: sender, Private: private, Data: append([]byte(nil), data...)}
	r.nextSeq++
	r.lines = append(r.lines, ln)
	if b.cfg.MaxLines > 0 && len(r.lines) > b.cfg.MaxLines {
		drop := len(r.lines) - b.cfg.MaxLines
		r.lines = append([]Line(nil), r.lines[drop:]...)
	}
	// Persist at most once per MaxSaveEvery (audit M3: the old code rewrote
	// the whole state file on EVERY post — an I/O amplification lever).
	if b.dir != "" && (b.lastSave.IsZero() || now.Sub(b.lastSave) >= b.cfg.MaxSaveEvery) {
		b.saveLocked() // best-effort
		b.lastSave = now
	}
	return ln, nil
}

// lineWireCost is what one line costs once the server has serialized it, which
// is the unit the page cap is stated in.
//
// The cap is documented as a ceiling on ONE poll RESPONSE, so it must charge
// response bytes. Charging len(Data) instead under-counts every line twice over:
// a []byte field travels base64 inside JSON, which is 4 bytes out per 3 in, so
// the payload alone is a third larger on the wire than in memory. MEASURED
// against json.Marshal of the very slice the handler writes, at MaxDataLen=4096
// and a stated 100,000 B cap: 27 lines charged 96,714 B (96.7% of cap) and
// serialized to 128,701 B, which is 128.7% of the cap -- a 1.3307x expansion, so
// the stated ceiling was exceeded on every full page.
//
// The envelope term covers the JSON scaffolding a line cannot avoid: field
// names, braces, commas, quotes, base64 padding, and the widest decimal forms of
// seq and ts. It is deliberately generous, because a cap that under-counts is
// the defect being fixed while a cap that over-counts by a few bytes costs a
// caller one extra page at worst.
func lineWireCost(ln Line) int {
	const jsonEnvelope = 96
	return (len(ln.Data)/3+1)*4 + len(ln.Sender) + len(ln.Channel) + jsonEnvelope
}

// Poll returns live lines in ch with seq > after. Expired lines are dropped.
// Unknown channels are NOT created by polling (polling must not consume the
// room budget).
func (b *Box) Poll(ch string, after uint64) []Line {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Line
	r := b.existingRoom(ch)
	if r == nil {
		return out
	}
	now := time.Now()
	r.pruneLocked(now, b.cfg)
	out = make([]Line, 0, 16)
	var page int
	for _, ln := range r.lines {
		if ln.Seq <= after {
			continue
		}
		if b.cfg.MaxPollBytes > 0 {
			// Charge the payload plus the envelope's fixed fields. A line whose
			// own payload exceeds the page budget is still returned: refusing it
			// would strand the cursor forever on a line the caller is entitled to
			// read, which is a worse failure than an oversized page of one.
			cost := lineWireCost(ln)
			if len(out) > 0 && page+cost > b.cfg.MaxPollBytes {
				break
			}
			page += cost
		}
		out = append(out, ln)
	}
	return out
}

// Heartbeat marks addr present in ch (bounded presence; no room creation).
//
// It returns WHY a heartbeat was refused, because it can be refused three
// different ways and the HTTP surface used to report all of them as success.
// MEASURED 2026-11-29 through BoxRoutes with MaxAddrLen=4: a POST /presence for
// addr "toolongaddr" answered 200 OK, and the box recorded only "ok" -- so the
// caller believed it was present in the room while no peer could see it. A
// refusal that reports success is the same defect shape as a halt flag nothing
// consults: the surface says the work happened.
//
// Presence is how peers discover each other on a rendezvous box, so a silent
// refusal is not cosmetic -- a user whose heartbeat is dropped is invisible to
// everyone in the room and has no way to learn that from the wire.
//
// NOTE the deliberate carve-out: a heartbeat for an EXISTING member is always
// answered nil even at the presence cap. The cap bounds NEW identities, so a
// full room must not evict or refuse the people already in it.
// Presence refusals, named so a caller can see WHICH bound was hit.
//
// These exist because the HTTP surface used to answer every one of them with
// 200 OK: the box dropped the heartbeat and told the caller it was fine, so a
// user whose heartbeat was refused was invisible to every peer in the room and
// had no way to learn it from the wire. A status code is the only channel the
// caller has, so the reason has to survive the trip.
var (
	ErrNameTooLong   = errors.New("channel: channel name too long")
	ErrAddrTooLong   = errors.New("channel: presence addr too long")
	ErrRoomLimit     = errors.New("channel: room limit reached")
	ErrPresenceLimit = errors.New("channel: presence limit reached")
)

func (b *Box) Heartbeat(ch, addr string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.withinName(ch) {
		return fmt.Errorf("%w (%d > %d)",
			ErrNameTooLong, len(ch), b.cfg.MaxNameLen)
	}
	if !b.withinAddr(addr) {
		return fmt.Errorf("%w (%d > %d)",
			ErrAddrTooLong, len(addr), b.cfg.MaxAddrLen)
	}
	r := b.existingRoom(ch)
	if r == nil {
		if b.cfg.MaxRooms > 0 && len(b.channels) >= b.cfg.MaxRooms {
			return fmt.Errorf("%w (%d) -- no new rooms",
				ErrRoomLimit, b.cfg.MaxRooms)
		}
		r = &room{nextSeq: 1, presence: map[string]int64{}}
		b.channels[ch] = r
	}
	if b.cfg.MaxPresence > 0 {
		if _, known := r.presence[addr]; !known && len(r.presence) >= b.cfg.MaxPresence {
			return fmt.Errorf("%w (%d) in this room -- the identity was not added",
				ErrPresenceLimit, b.cfg.MaxPresence)
		}
	}
	r.presence[addr] = time.Now().UnixMilli()
	return nil
}

// Online returns the live members of ch (heartbeat within PresenceTTL).
func (b *Box) Online(ch string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.existingRoom(ch)
	if r == nil {
		return nil
	}
	cut := time.Now().Add(-b.cfg.PresenceTTL).UnixMilli()
	out := make([]string, 0, len(r.presence))
	for addr, ts := range r.presence {
		if ts >= cut {
			out = append(out, addr)
		}
	}
	return out
}

// Reap evicts expired lines and stale presence across all rooms.
func (b *Box) Reap(now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	reclaimed := 0
	cut := now.Add(-b.cfg.PresenceTTL).UnixMilli()
	for name, r := range b.channels {
		n += r.pruneLocked(now, b.cfg)
		for addr, ts := range r.presence {
			if ts < cut {
				delete(r.presence, addr)
			}
		}
		// A room with no lines and no live presence holds one of the MaxRooms
		// slots while serving nobody. Before this the room map was
		// append-only: pruneLocked emptied a room's lines and the loop above
		// emptied its presence, but the room itself was never released, so
		// len(channels) never fell. MaxRooms therefore latched on the
		// HIGH-WATER COUNT of distinct channel names ever posted to, not on how
		// many were in use.
		//
		// MEASURED before this fix, MaxRooms=2: post #a, post #b, let every line
		// expire, Reap -> "reaped 2 lines", both rooms 0 lines / 0 presence,
		// and POST #c still answered "room limit (2) exceeded — no new rooms".
		// Waiting cannot fix that and nothing else would either, so 256
		// one-line channels opened once bricked the box permanently against
		// every future channel. Deleting from a map during a range over that
		// same map is defined behaviour in Go, so the release happens in place.
		if len(r.lines) == 0 && len(r.presence) == 0 {
			b.releaseLocked(name, r)
			reclaimed++
		}
	}
	if n > 0 || reclaimed > 0 {
		b.saveLocked()
	}
	// Count the pass even when it removed nothing: a frozen pass count is the
	// dead-reaper signal, and a pass that only ever counted removals would read
	// as frozen on a quiet box.
	b.reapPasses++
	b.reapRemoved += uint64(n)
	b.lastReapRemoved = int64(n)
	b.reapReclaimed += uint64(reclaimed)
	b.lastReclaimed = int64(reclaimed)
	b.lastReapPass = now.UnixNano()
	return n
}

// releaseLocked frees one room's MaxRooms slot, preserving its sequence
// high-water mark for a later recreation. Caller holds b.mu.
//
// The floor table is BOUNDED, deliberately. Keeping every reclaimed channel's
// floor forever would be the same unbounded memory the room cap exists to
// prevent, one field over — an attacker cycling one-line channels would grow it
// without limit while never exceeding MaxRooms live. So it holds at most
// MaxRooms entries, oldest insertion evicted first, and losing an entry costs
// only what the pre-fix code cost every room: a client's cursor can outlive the
// sequence it points at.
func (b *Box) releaseLocked(name string, r *room) {
	delete(b.channels, name)
	if r.nextSeq <= 1 {
		return // no line was ever served, so there is no sequence to preserve
	}
	if _, seen := b.seqFloor[name]; !seen {
		b.seqOrder = append(b.seqOrder, name)
	}
	b.seqFloor[name] = r.nextSeq
	for b.cfg.MaxRooms > 0 && len(b.seqOrder) > b.cfg.MaxRooms {
		oldest := b.seqOrder[0]
		b.seqOrder = b.seqOrder[1:]
		delete(b.seqFloor, oldest)
	}
}

func (r *room) pruneLocked(now time.Time, cfg BoxConfig) int {
	if cfg.LineTTL <= 0 {
		return 0
	}
	cut := now.Add(-cfg.LineTTL).UnixMilli()
	keep := 0
	for _, ln := range r.lines {
		if ln.TS >= cut {
			r.lines[keep] = ln
			keep++
		}
	}
	removed := len(r.lines) - keep
	r.lines = r.lines[:keep]
	return removed
}

// --- endpoint crypto helpers (the client side, NOT the box) ---

// Key is a per-channel symmetric key. Nil/zero-length means the channel is
// public (lines are plaintext). Private rooms share one Key among members.
type Key [32]byte

// SealLine encrypts a plaintext line under the channel key with a fresh random
// XChaCha20 nonce. Output is nonce(24) || ciphertext. The nonce rides in the
// clear (it is not secret); the box never holds the key, so it cannot read the
// room. Compost: rotate the Key and old lines become unrecoverable.
func SealLine(k *Key, ch string, plaintext []byte) ([]byte, error) {
	key, err := deriveChannelKey(k, ch)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(key)

	nonce := make([]byte, crypto.NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct, err := crypto.Seal(plaintext, key, nonce)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, crypto.NonceSize+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// OpenLine decrypts a line sealed by SealLine. Wrong key/channel -> AEAD fail.
func OpenLine(k *Key, ch string, blob []byte) ([]byte, error) {
	if len(blob) <= crypto.NonceSize {
		return nil, errors.New("channel: short sealed line")
	}
	key, err := deriveChannelKey(k, ch)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(key)
	return crypto.Open(blob[crypto.NonceSize:], key, blob[:crypto.NonceSize])
}

// deriveChannelKey derives a deterministic per-channel AEAD key from the
// shared channel key. Nonce uniqueness comes from the random per-line nonce,
// so no sequence state needs to be shared between sender and box.
func deriveChannelKey(k *Key, ch string) ([]byte, error) {
	h := hkdf.New(sha256.New, k[:], nil, []byte("compost/channel/key/"+ch))
	key := make([]byte, crypto.KeySize)
	if _, err := io.ReadFull(h, key); err != nil {
		return nil, err
	}
	return key, nil
}

// Hex serializes a Key (for config/persistence).
func (k *Key) Hex() string { return hex.EncodeToString(k[:]) }

// KeyFromHex parses a 32-byte hex channel key.
func KeyFromHex(s string) (*Key, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, err
	}
	var k Key
	copy(k[:], b)
	return &k, nil
}
