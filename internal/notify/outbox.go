package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Outbox is a durable, at-least-once notification queue. It stores only Event
// metadata; provider credentials remain in memory/environment and never enter
// the queue file. A provider failure leaves the event queued for retry.
type Outbox struct {
	// drainCount counts completed worker drain passes. It is the FIRST field
	// so the 64-bit atomic stays aligned on 32-bit platforms. Test-only
	// observation point: waiting on the counter distinguishes a starved
	// scheduler (counter stuck) from a broken retry loop (counter advances
	// while delivery does not).
	drainCount atomic.Uint64

	path     string
	dispatch *Dispatcher
	retry    time.Duration
	wake     chan struct{}
	done     chan struct{}
	wg       sync.WaitGroup
	mu       sync.Mutex
	sendMu   sync.Mutex
	pending  []Event
	closed   bool

	// RETENTION. P0-5: anything this product persists that is message-related
	// either has a retention policy the user controls or it is not a
	// compostable messenger. MEASURED 2026-12-03 by driving the real Enqueue
	// with a provider that always fails (the only state in which events stay
	// queued): 2000 alerts -- every one carrying a TxID and a subject line --
	// left 323,809 bytes and 2000 lines in outbox/<user>.jsonl, with no
	// ceiling and nothing that aged an entry out. The queue file is the
	// operator's own tree under `mailbox host`, so an unbounded one is a
	// growing identity-shaped trail, not merely a full disk.
	maxPending int
	maxAge     time.Duration
	// truncatedTail counts a torn FINAL line this open tolerated (see
	// readEvents). Published, never silent: one alert is gone, and a crash that
	// leaves it must not render as a clean queue.
	truncatedTail int
	// Drops are counted APART from each other and never inferred from a
	// shorter queue, because "the queue is empty" and "every alert in it aged
	// out" are different facts about the product. A zero here means MEASURED
	// NONE; a build with no such field could not say either way.
	droppedCap int
	droppedAge int
}

const (
	// DefaultMaxPending bounds how many queued alerts a fresh Outbox keeps on
	// disk. A bound rather than none is the P0-5 default: an operator who
	// wants an unbounded queue can say so, but cannot get one by omission.
	DefaultMaxPending = 1000
	// DefaultMaxAge bounds how long a queued alert may sit on disk. Alerts are
	// a nudge that mail arrived; one from a week ago is history, and history
	// in a compostable messenger needs a policy, not an accident.
	DefaultMaxAge = 7 * 24 * time.Hour
)

// Retention is the bound an Outbox keeps on persisted message metadata.
//
// MaxPending == 0 and MaxAge == 0 mean "no bound", which SetRetention accepts
// but nothing sets by default: a messenger that writes an unbounded
// message-metadata file fails P0-5.
type Retention struct {
	MaxPending int
	MaxAge     time.Duration
}

// RetentionStats reports what a retention policy has discarded, and what it is
// still holding.
//
// The two drop counts are reported separately because they mean different
// things to whoever reads them: DroppedCap says the provider fell behind,
// DroppedAge says nobody read the mailbox for a while. Collapsing them into one
// number would answer neither question, and leaving them out entirely is how a
// silently discarded alert becomes indistinguishable from one never queued.
type RetentionStats struct {
	Pending    int
	DroppedCap int
	DroppedAge int
	// TruncatedTail counts a torn FINAL line the last open tolerated. It is a
	// LOSS and it is counted apart from the two retention drops, because the
	// remedies are opposite: a cap/age drop is the policy working, while a
	// truncated tail is a crash mid-append and the alert it held is gone.
	// A zero here means one was MEASURED NONE, never that nobody looked.
	TruncatedTail int
	MaxPending    int
	MaxAge        time.Duration
}

// SetRetention applies a bound and prunes immediately, rewriting the queue
// file in the same call. Setting a policy that only trimmed the in-memory
// slice would leave the bytes on disk -- which is the half of P0-5 that a
// compostable messenger actually has to get right.
func (o *Outbox) SetRetention(r Retention) error {
	if o == nil {
		return errors.New("notify outbox: nil outbox")
	}
	if r.MaxPending < 0 || r.MaxAge < 0 {
		return errors.New("notify outbox: negative retention")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return errors.New("notify outbox: closed")
	}
	o.maxPending = r.MaxPending
	o.maxAge = r.MaxAge
	return o.pruneLocked(time.Now())
}

// RetentionStats returns the current bound and what it has discarded.
func (o *Outbox) RetentionStats() RetentionStats {
	if o == nil {
		return RetentionStats{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return RetentionStats{
		Pending:       len(o.pending),
		DroppedCap:    o.droppedCap,
		DroppedAge:    o.droppedAge,
		TruncatedTail: o.truncatedTail,
		MaxPending:    o.maxPending,
		MaxAge:        o.maxAge,
	}
}

// pruneLocked applies the retention policy and rewrites the queue file when
// anything was dropped. Callers hold o.mu.
//
// The counters move ONLY after the rewrite lands: if writeEvents fails, memory
// and disk must still agree, and the extra bytes on disk are the safe
// direction (an alert may repeat, which beats one silently vanishing).
//
// An event with a zero Received is never age-dropped. It is not a young event,
// it is an unstamped one, and inferring youth from a missing stamp is the same
// absent-reads-as-zero mistake this file exists to avoid.
func (o *Outbox) pruneLocked(now time.Time) error {
	if o.maxPending <= 0 && o.maxAge <= 0 {
		return nil
	}
	aged := 0
	kept := make([]Event, 0, len(o.pending))
	for _, e := range o.pending {
		if o.maxAge > 0 && !e.Received.IsZero() && now.Sub(e.Received) > o.maxAge {
			aged++
			continue
		}
		kept = append(kept, e)
	}
	capped := 0
	// Age first, then count: an expired entry must not consume a slot that a
	// live one could have used.
	if o.maxPending > 0 && len(kept) > o.maxPending {
		capped = len(kept) - o.maxPending
		// The queue is append-ordered, so the head is the oldest.
		kept = kept[capped:]
	}
	if aged == 0 && capped == 0 {
		return nil
	}
	if err := writeEvents(o.path, kept); err != nil {
		return fmt.Errorf("notify outbox: retention rewrite: %w", err)
	}
	o.pending = kept
	o.droppedAge += aged
	o.droppedCap += capped
	// PERSISTED, because the queue file holds only LIVE events. Without this a
	// restart reads every counter back as zero, and "nothing was ever destroyed"
	// becomes indistinguishable from "nothing was destroyed since the last
	// restart" -- the absent-reads-as-zero mistake this file already refuses for
	// `Received` and for `invalid`.
	if err := writeRetentionCounts(o.path, o.droppedCap, o.droppedAge); err != nil {
		return fmt.Errorf("notify outbox: retention counters: %w", err)
	}
	return nil
}

// NewOutbox opens or creates a 0600 JSON-lines queue and starts its retry
// worker. Retry is the minimum delay between failed delivery attempts.
func NewOutbox(path string, dispatch *Dispatcher, retry time.Duration) (*Outbox, error) {
	if path == "" {
		return nil, errors.New("notify outbox: empty path")
	}
	if dispatch == nil {
		return nil, errors.New("notify outbox: nil dispatcher")
	}
	if retry <= 0 {
		retry = 30 * time.Second
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("notify outbox: create parent: %w", err)
	}
	if f, err := os.OpenFile(path, os.O_CREATE, 0o600); err != nil {
		return nil, fmt.Errorf("notify outbox: create: %w", err)
	} else {
		_ = f.Close()
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("notify outbox: chmod: %w", err)
		}
	}
	pending, truncatedTail, err := readEvents(path)
	if err != nil {
		return nil, err
	}
	droppedCap, droppedAge, err := readRetentionCounts(path)
	if err != nil {
		return nil, err
	}
	o := &Outbox{path: path, dispatch: dispatch, retry: retry,
		pending: pending, wake: make(chan struct{}, 1), done: make(chan struct{}),
		maxPending: DefaultMaxPending, maxAge: DefaultMaxAge,
		droppedCap: droppedCap, droppedAge: droppedAge,
		truncatedTail: truncatedTail}
	// Applied at OPEN as well as on Enqueue: a queue written by an older build
	// can already hold more than the bound, and waiting for the next arrival
	// would leave the excess on disk forever for a mailbox nobody messages
	// again.
	if err := o.pruneLocked(time.Now()); err != nil {
		return nil, err
	}
	o.wg.Add(1)
	go o.run()
	select {
	case o.wake <- struct{}{}:
	default:
	}
	return o, nil
}

// Enqueue durably appends an event before returning. It is safe for concurrent
// callers. Delivery is asynchronous and does not hold the queue lock while a
// provider network request runs.
func (o *Outbox) Enqueue(e Event) error {
	if o == nil {
		return errors.New("notify outbox: nil outbox")
	}
	if err := validateEvent(e); err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("notify outbox: encode: %w", err)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return errors.New("notify outbox: closed")
	}
	for _, pending := range o.pending {
		if pending.TxID == e.TxID {
			return nil
		}
	}
	f, err := os.OpenFile(o.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("notify outbox: open: %w", err)
	}
	_, werr := f.Write(append(raw, '\n'))
	cerr := f.Close()
	if werr != nil {
		return fmt.Errorf("notify outbox: append: %w", werr)
	}
	if cerr != nil {
		return fmt.Errorf("notify outbox: close: %w", cerr)
	}
	o.pending = append(o.pending, e)
	// RETENTION is enforced on arrival, not only at open, so a queue that
	// crosses its bound while the provider is unreachable is trimmed as it
	// grows rather than only on the next process start.
	if err := o.pruneLocked(time.Now()); err != nil {
		return err
	}
	select {
	case o.wake <- struct{}{}:
	default:
	}
	return nil
}

// Close stops the retry worker. Queued events remain on disk for a later
// process start; an event may be delivered more than once across a crash.
// Flush synchronously attempts queued events in order until the queue is empty,
// the context is canceled, or a provider rejects an event. Failed events remain
// durable for the background retry worker or a later process start.
func (o *Outbox) Flush(ctx context.Context) error {
	if o == nil {
		return errors.New("notify outbox: nil outbox")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	o.sendMu.Lock()
	defer o.sendMu.Unlock()
	for {
		o.mu.Lock()
		if o.closed {
			o.mu.Unlock()
			return errors.New("notify outbox: closed")
		}
		if len(o.pending) == 0 {
			o.mu.Unlock()
			return nil
		}
		e := o.pending[0]
		o.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if err := o.dispatch.Send(e); err != nil {
			return err
		}
		o.mu.Lock()
		if len(o.pending) > 0 {
			o.pending = o.pending[1:]
			if err := writeEvents(o.path, o.pending); err != nil {
				o.pending = append([]Event{e}, o.pending...)
				o.mu.Unlock()
				return fmt.Errorf("notify outbox: compact: %w", err)
			}
		}
		o.mu.Unlock()
	}
}

func (o *Outbox) Close() error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	if !o.closed {
		o.closed = true
		close(o.done)
	}
	o.mu.Unlock()
	o.wg.Wait()
	return nil
}

func (o *Outbox) run() {
	defer o.wg.Done()
	t := time.NewTicker(o.retry)
	defer t.Stop()
	for {
		select {
		case <-o.wake:
			o.drainOnce()
		case <-t.C:
			o.drainOnce()
		case <-o.done:
			return
		}
	}
}

// drainOnce runs exactly one drain pass and counts it. The worker calls this
// so tests can observe the loop is alive at all; tests also drive it
// synchronously to assert delivery properties without scheduling luck.
func (o *Outbox) drainOnce() {
	o.drain()
	o.drainCount.Add(1)
}

// pruneOnTick applies the retention policy from the worker's own clock.
//
// WHY THIS EXISTS SEPARATELY FROM THE ARRIVAL PRUNE: MaxAge was enforced at
// open, on Enqueue and in SetRetention -- every one of which is driven by an
// ARRIVAL or a policy change. A queue whose provider is permanently down
// receives neither, so an alert could sit on disk indefinitely while
// RetentionStats stated a MaxAge. That is a retention policy announced and not
// enforced, which P0-5 does not allow: the log file that grows without bound
// and contains message metadata is exactly what makes "messages rot" false.
//
// A failed trim leaves the bytes on disk and is the safe direction (an alert
// may repeat; it must not silently vanish), so the error is not escalated into
// the delivery path -- drain still attempts the head either way.
func (o *Outbox) pruneOnTick(now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return
	}
	_ = o.pruneLocked(now)
}

func (o *Outbox) drain() {
	o.sendMu.Lock()
	defer o.sendMu.Unlock()

	// AGE BEFORE SEND, and independently of any arrival. An expired head must
	// never be handed to the provider, and a queue nobody is enqueueing into
	// (provider down, mailbox quiet) must still age out.
	o.pruneOnTick(time.Now())

	o.mu.Lock()
	if o.closed || len(o.pending) == 0 {
		o.mu.Unlock()
		return
	}
	e := o.pending[0]
	o.mu.Unlock()

	if err := o.dispatch.Send(e); err != nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.pending) == 0 {
		return
	}
	// One worker is the only sender, so the head is still the event sent.
	o.pending = o.pending[1:]
	if err := writeEvents(o.path, o.pending); err != nil {
		// Keep the event in memory and on disk if compaction fails. It may
		// be delivered again, which is safer than losing an alert.
		o.pending = append([]Event{e}, o.pending...)
	}
}

func validateEvent(e Event) error {
	if e.TxID == "" {
		return errors.New("notify outbox: empty txid")
	}
	if len(e.TxID) > 256 || len(e.Subject) > 256 {
		return errors.New("notify outbox: event metadata too long")
	}
	if strings.ContainsAny(e.TxID, "\r\n") || strings.ContainsAny(e.Subject, "\r\n") {
		return errors.New("notify outbox: metadata contains CR/LF")
	}
	return nil
}

// retentionPath names the sidecar that records what this queue DESTROYED.
//
// It exists because the queue file itself holds only live events: rewrite it and
// the evidence of what left it goes with them. Measured 2026-12-05 by driving
// the real Outbox past its bound and reopening it -- 15 alerts dropped on the
// cap, then DroppedCap=0 after restart: a destroyed count republished as a
// clean zero, which tells an operator the opposite of what happened.
func retentionPath(path string) string { return path + ".retention.json" }

// readRetentionCounts returns the counters a previous process persisted.
//
// A MISSING file is a genuine zero: this sidecar is written the first time
// anything is dropped, so a queue that never dropped anything has no file. A
// CORRUPT file is REFUSED rather than read as zero, because a counter that
// cannot be parsed is unmeasured, not clean -- the same distinction this file
// draws for an unstamped Event.
func readRetentionCounts(path string) (int, int, error) {
	raw, err := os.ReadFile(retentionPath(path))
	if os.IsNotExist(err) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, fmt.Errorf("notify outbox: retention counters: %w", err)
	}
	var c struct {
		DroppedCap int `json:"dropped_cap"`
		DroppedAge int `json:"dropped_age"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return 0, 0, fmt.Errorf("notify outbox: retention counters corrupt: %w", err)
	}
	if c.DroppedCap < 0 || c.DroppedAge < 0 {
		return 0, 0, errors.New("notify outbox: retention counters negative")
	}
	return c.DroppedCap, c.DroppedAge, nil
}

// writeRetentionCounts persists the CUMULATIVE drop counters atomically, so a
// reader never sees a half-written sidecar and a restart resumes from the real
// total rather than from zero.
func writeRetentionCounts(path string, droppedCap, droppedAge int) error {
	raw, err := json.Marshal(map[string]int{
		"dropped_cap": droppedCap,
		"dropped_age": droppedAge,
		// Stated so a reader knows these counts span process lifetimes and are
		// not a window that resets.
		"cumulative": 1,
	})
	if err != nil {
		return err
	}
	tmp := retentionPath(path) + ".tmp"
	if err := os.WriteFile(tmp, append(raw, byte(10)), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, retentionPath(path))
}

// readEvents loads the queue, tolerating a TRUNCATED FINAL LINE.
//
// A crash (or a kill) between the append and the kernel's flush leaves a
// partial last line: `{"txid":"abc","subj` with no closing brace and no
// trailing newline. The pre-fix reader returned on the first unmarshal
// failure, so NewOutbox refused to open AT ALL and every GOOD alert ahead of
// the fragment became unreachable -- not merely the truncated one.
//
// MEASURED 2026-12-07 on DESKTOP-V52NF2O: a queue holding two enqueued events
// (174 bytes) plus a 19-byte partial append from a simulated mid-write crash
// made NewOutbox return `notify outbox: corrupt queue: unexpected end of JSON
// input`, so the two recoverable alerts could never be delivered or pruned.
// A file whose ONLY line was a fragment refused identically.
//
// The rule is the one internal/mailbox already applies to messages.log: a
// partial write must not brick the store. The tolerance is NARROW on purpose,
// so a genuinely corrupt queue cannot pass as a crash:
//   - the tolerable line is the LAST one, AND
//   - the file does not end with a newline.
// Every append this package writes ends with '\n', so a malformed line that is
// followed by more data, or that its own newline terminates, was not a torn
// append and is still refused.
//
// The tolerated fragment is COUNTED and published, because one alert is gone
// and a silent opener would render a crash as a clean queue.
func readEvents(path string) ([]Event, int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	var out []Event
	// Only a non-empty file whose last byte is not '\n' can carry a torn
	// append. An empty file, and any file ending in its terminator, cannot.
	torn := len(raw) > 0 && raw[len(raw)-1] != '\n'
	lines := strings.Split(string(raw), "\n")
	truncated := 0
	for i, line := range lines {
		if line == "" {
			continue // the terminator of a previous line, or an empty file
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			if torn && i == len(lines)-1 {
				truncated = 1 // the fragment a crash leaves; counted, not hidden
				continue
			}
			return nil, 0, fmt.Errorf("notify outbox: corrupt queue: %w", err)
		}
		if err := validateEvent(e); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, truncated, nil
}

func writeEvents(path string, events []Event) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
