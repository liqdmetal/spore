package swarm

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/store"
)

// Holder is one place a swarm's bodies may be fetched from: a name for reports
// and errors (an address, never a ticket), and the function that asks it.
type Holder struct {
	Name string
	Get  Source
}

// ErrNoHolder means every holder in a pool has been dropped for serving bytes
// that do not hash to what was asked for, so nobody is left to ask.
var ErrNoHolder = errors.New("swarm: every holder was dropped for serving wrong bytes")

// Pool spreads requests across several holders and keeps a holder only while it
// is honest.
//
// Each request starts at the next holder in rotation, so a multi-piece fetch
// draws from all of them, and moves on to the next when a holder does not have
// the body or cannot be reached: partial seeders are normal, so neither is held
// against a holder. A holder that answers with bytes that do not hash to the
// address asked for is DROPPED for the life of the pool. Only the holder can
// cause that, and it is the one fault a retry cannot fix.
type Pool struct {
	holders []*poolHolder
	next    atomic.Uint64
}

type poolHolder struct {
	Holder
	mu      sync.Mutex
	served  int
	misses  int
	dropped error
}

// HolderReport is what one holder did during a pool's life.
type HolderReport struct {
	Name string
	// Served counts bodies this holder supplied that verified.
	Served int
	// Misses counts requests it could not answer (not held, unreachable).
	Misses int
	// Dropped is non-nil if the holder served wrong bytes, and says what.
	Dropped error
}

// NewPool builds a pool over the holders, in the order given. It needs at
// least one.
func NewPool(holders ...Holder) (*Pool, error) {
	if len(holders) == 0 {
		return nil, errors.New("swarm: a pool needs at least one holder")
	}
	p := &Pool{}
	for i, h := range holders {
		if h.Get == nil {
			return nil, fmt.Errorf("swarm: holder %d (%q) has no Get", i, h.Name)
		}
		p.holders = append(p.holders, &poolHolder{Holder: h})
	}
	return p, nil
}

// Source returns the pool as a Source for Fetch and OpenManifest.
func (p *Pool) Source() Source { return p.get }

func (p *Pool) get(ctx context.Context, cid [32]byte) ([]byte, error) {
	n := uint64(len(p.holders))
	start := p.next.Add(1) - 1
	var misses []error
	live := 0
	for k := uint64(0); k < n; k++ {
		h := p.holders[(start+k)%n]
		if h.isDropped() {
			continue
		}
		live++
		b, err := h.Get(ctx, cid)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			h.record(func() { h.misses++ })
			misses = append(misses, fmt.Errorf("%s: %w", h.Name, err))
			continue
		}
		if got := crypto.CID(b); got != cid {
			h.record(func() {
				if h.dropped == nil {
					h.dropped = fmt.Errorf("%w: asked for %x, served bytes hashing to %x", store.ErrBodyMismatch, cid[:8], got[:8])
				}
			})
			misses = append(misses, fmt.Errorf("%s: dropped: %w", h.Name, store.ErrBodyMismatch))
			continue
		}
		h.record(func() { h.served++ })
		return b, nil
	}
	if live == 0 {
		return nil, ErrNoHolder
	}
	return nil, fmt.Errorf("no holder supplied %x: %w", cid[:8], errors.Join(misses...))
}

func (h *poolHolder) isDropped() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dropped != nil
}

func (h *poolHolder) record(f func()) {
	h.mu.Lock()
	f()
	h.mu.Unlock()
}

// Report returns what each holder did, in the order the pool was built.
func (p *Pool) Report() []HolderReport {
	out := make([]HolderReport, len(p.holders))
	for i, h := range p.holders {
		h.mu.Lock()
		out[i] = HolderReport{Name: h.Name, Served: h.served, Misses: h.misses, Dropped: h.dropped}
		h.mu.Unlock()
	}
	return out
}
