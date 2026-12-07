package store

import (
	"fmt"
	"sync"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

type entry struct {
	body     []byte
	deadline time.Time
}

// MemStore is an in-memory Store guarded by a mutex. It is the scaffold
// backend; a DHT implementation satisfies the same interface.
type MemStore struct {
	mu    sync.RWMutex
	items map[[32]byte]entry
}

// NewMemStore returns an empty store.
func NewMemStore() *MemStore {
	return &MemStore{items: make(map[[32]byte]entry)}
}

func (s *MemStore) Put(cid [32]byte, body []byte, deadline time.Time) error {
	// THE WRITE LEG REFUSED NOTHING, so the read leg had to. MEASURED
	// 2026-12-22 on DESKTOP-V52NF2O through the real Put/Get pair: Put of a body
	// that does not hash to cid returned nil and KEPT the bytes, so an unservable
	// entry sat in the map until its deadline (never, with no deadline) while the
	// pusher was told the store had accepted it. Get then refused it with
	// ErrBodyMismatch -- which reads as a lying substrate rather than as the
	// caller's own mis-addressing, and the two want opposite remedies.
	//
	// Refused BEFORE the lock and before the copy: a body that cannot be served
	// has no reason to be stored, and holding the write lock to reject it would
	// serialise every honest Put behind a bad one.
	if sum := crypto.CID(body); sum != cid {
		return fmt.Errorf("memstore: body %x does not hash to the address it was "+
			"offered under: %w (want %x, got %x)", cid, ErrPutBodyMismatch,
			cid[:8], sum[:8])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[cid] = entry{body: append([]byte(nil), body...), deadline: deadline}
	return nil
}

func (s *MemStore) Get(cid [32]byte) ([]byte, error) {
	s.mu.RLock()
	e, ok := s.items[cid]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	if !e.deadline.IsZero() && time.Now().After(e.deadline) {
		return nil, ErrExpired
	}
	// A STORE THAT HANDS BACK WHATEVER IT HOLDS IS NOT A CONTENT-ADDRESSED
	// STORE, and this read leg verified nothing while every sibling did.
	//
	// MEASURED 2026-12-22 on DESKTOP-V52NF2O through the real Put/Get pair:
	//
	//     Put(cid, body)            -> nil            (no hash check on write)
	//     Get(cid)                  -> body, nil      (no hash check on read)
	//     crypto.CID(body) != cid   -> true           (the lie was never seen)
	//
	// DiskStore.Get refuses exactly this with ErrBodyMismatch, and so do
	// HTTPStore, IPFS, iroh and MultiStore on their read legs -- this was the
	// one carrier left. It matters beyond theory because MemStore is NOT a
	// test fixture: cmd/spore/main.go (session endpoint, :320), the daemon
	// paths at :912 and :1096, e2cmd.go:1210, relaycmd.go:101 and
	// cmd/liveevmsend all build one, and the CID is both the retrieval key and
	// the on-chain commitment, so nothing downstream re-derives the address.
	// The caller's next move after a successful Get is to DECRYPT what it was
	// handed.
	//
	// ErrBodyMismatch, not a generic error, and the bytes are NOT returned: a
	// refusal that hands back the body it refused is not a refusal, and the
	// caller must be able to tell a substituted body from a missing or expired
	// one (opposite remedies: distrust the substrate vs. retry elsewhere).
	raw := append([]byte(nil), e.body...)
	if sum := crypto.CID(raw); sum != cid {
		return nil, fmt.Errorf("memstore: body %x: %w (want %x, got %x)",
			cid, ErrBodyMismatch, cid[:8], sum[:8])
	}
	return raw, nil
}

func (s *MemStore) Delete(cid [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[cid]; !ok {
		return ErrNotFound
	}
	delete(s.items, cid)
	return nil
}

func (s *MemStore) Reap(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for cid, e := range s.items {
		if !e.deadline.IsZero() && now.After(e.deadline) {
			delete(s.items, cid)
			n++
		}
	}
	return n
}

func (s *MemStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.items)
}
