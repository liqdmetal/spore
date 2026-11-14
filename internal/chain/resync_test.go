package chain

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// evictError stands in for a backend's stale-cursor error; the fake
// chain below maps it back to a resync cursor, like lora.Backend does
// with *lora.CursorEvictedError.
type evictError struct{ oldest uint64 }

func (e *evictError) Error() string { return fmt.Sprintf("cursor evicted, oldest %d", e.oldest) }

type resyncChain struct {
	calls   int
	cursors []uint64
}

func (c *resyncChain) Name() string                                { return "resync" }
func (c *resyncChain) Address(ctx context.Context) (string, error) { return "x", nil }
func (c *resyncChain) Height(ctx context.Context) (uint64, error)  { return 0, nil }
func (c *resyncChain) PostPayload(ctx context.Context, to string, p Payload, amountHint uint64) (PostResult, error) {
	return PostResult{}, nil
}
func (c *resyncChain) ListIncoming(ctx context.Context, cursor uint64) ([]Incoming, error) {
	c.calls++
	c.cursors = append(c.cursors, cursor)
	if cursor < 5 {
		return nil, &evictError{oldest: 5}
	}
	if cursor == 5 {
		return []Incoming{{TxID: "kept", TopoHeight: 5, ScanHeight: 5}}, nil
	}
	return nil, nil
}
func (c *resyncChain) ResyncCursor(err error) (uint64, bool) {
	var e *evictError
	if errors.As(err, &e) {
		return e.oldest, true
	}
	return 0, false
}

// Watch must surface the eviction once on errc, resync from the
// oldest retained frame, and deliver from there — instead of
// spinning forever on the dead cursor or silently skipping the gap.
func TestWatchResyncsOnEvictedCursor(t *testing.T) {
	c := &resyncChain{}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	in, errc := Watch(ctx, c, WatchOpts{MinHeight: 3, Interval: 10 * time.Millisecond})

	var delivered []Incoming
	var errs []error
loop:
	for {
		select {
		case inc, ok := <-in:
			if !ok {
				break loop
			}
			delivered = append(delivered, inc)
		case err := <-errc:
			errs = append(errs, err)
		case <-ctx.Done():
			break loop
		}
	}
	if len(delivered) != 1 || delivered[0].TxID != "kept" {
		t.Fatalf("delivered = %+v, want exactly the resynced frame", delivered)
	}
	if len(errs) != 1 {
		t.Fatalf("eviction notices on errc = %d, want exactly 1: %v", len(errs), errs)
	}
	var e *evictError
	if !errors.As(errs[0], &e) || e.oldest != 5 {
		t.Fatalf("errc error = %v, want the eviction error (oldest 5)", errs[0])
	}
	// The dead cursor must never be polled again after the eviction:
	// exactly one poll below the resync point (the evicting one),
	// everything after it at or above 5.
	stale := 0
	for i, cur := range c.cursors {
		if cur < 5 {
			stale++
			if i != 0 {
				t.Fatalf("dead cursor re-polled at call %d (cursors %v)", i, c.cursors)
			}
		}
	}
	if stale != 1 {
		t.Fatalf("stale-cursor polls = %d, want exactly 1 (cursors %v)", stale, c.cursors)
	}
}
