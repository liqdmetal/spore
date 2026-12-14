package swarm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/store"
)

// holderOf serves from st, optionally holding only some of the bodies, the way
// a partial seeder does.
func holderOf(name string, st store.Store, keep func(cid [32]byte) bool) Holder {
	return Holder{Name: name, Get: func(_ context.Context, cid [32]byte) ([]byte, error) {
		if keep != nil && !keep(cid) {
			return nil, store.ErrNotFound
		}
		return st.Get(cid)
	}}
}

// sharded splits a share's bodies across k holders by piece index, with the
// manifest on holder 0 only: no single holder has the whole file.
func sharded(t *testing.T, st store.Store, tk Ticket, m *Manifest, k int) []Holder {
	t.Helper()
	owner := map[[32]byte]int{tk.SwarmID: 0}
	for i, cid := range m.Pieces {
		owner[cid] = i % k
	}
	var hs []Holder
	for h := 0; h < k; h++ {
		h := h
		hs = append(hs, holderOf(fmt.Sprintf("holder-%d", h), st, func(cid [32]byte) bool { return owner[cid] == h }))
	}
	return hs
}

func TestManyPartialHoldersTogetherDeliverTheFile(t *testing.T) {
	for _, par := range []int{1, 3, 8} {
		data := pattern(20*1024 + 77)
		st := store.NewMemStore()
		tk, m := mustShare(t, st, data, Options{PieceSize: 1024})
		pool, err := NewPool(sharded(t, st, tk, m, 3)...)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if _, err := Fetch(context.Background(), pool.Source(), tk, &out, FetchOptions{Parallel: par}); err != nil {
			t.Fatalf("parallel %d: %v", par, err)
		}
		if !bytes.Equal(out.Bytes(), data) {
			t.Fatalf("parallel %d: bytes differ", par)
		}
		for _, r := range pool.Report() {
			if r.Served == 0 || r.Dropped != nil {
				t.Fatalf("parallel %d: %+v", par, r)
			}
		}
	}
}

// lying serves wrong bytes for everything, and counts how often it was asked.
func lying(name string, asked *atomic.Int64) Holder {
	return Holder{Name: name, Get: func(_ context.Context, cid [32]byte) ([]byte, error) {
		asked.Add(1)
		return []byte("not the body you asked for"), nil
	}}
}

func TestALyingHolderIsDroppedAndTheFetchStillCompletes(t *testing.T) {
	data := pattern(30 * 1024)
	st := store.NewMemStore()
	tk, _ := mustShare(t, st, data, Options{PieceSize: 1024})
	var asked atomic.Int64
	pool, err := NewPool(lying("liar", &asked), holderOf("honest-a", st, nil), holderOf("honest-b", st, nil))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := Fetch(context.Background(), pool.Source(), tk, &out, FetchOptions{Parallel: 4}); err != nil {
		t.Fatalf("fetch with one liar among three: %v", err)
	}
	if !bytes.Equal(out.Bytes(), data) {
		t.Fatal("bytes differ")
	}
	rep := pool.Report()
	if rep[0].Dropped == nil || !errors.Is(rep[0].Dropped, store.ErrBodyMismatch) || rep[0].Served != 0 {
		t.Fatalf("liar's report: %+v", rep[0])
	}
	// Dropped on its first lie. Workers that had already picked it when the
	// first lie landed may each ask it once more, so the bound is the window.
	if n := asked.Load(); n > 4 {
		t.Fatalf("the liar was asked %d times after it was caught; want at most the parallel window (4)", n)
	}
	if rep[1].Served+rep[2].Served != 31 { // 30 pieces + the manifest
		t.Fatalf("honest holders served %d and %d bodies, want 31 in all", rep[1].Served, rep[2].Served)
	}
}

func TestWhenEveryHolderLiesTheFetchFailsAsAMismatch(t *testing.T) {
	st := store.NewMemStore()
	tk, _ := mustShare(t, st, pattern(3000), Options{PieceSize: 1024})
	var a, b atomic.Int64
	pool, _ := NewPool(lying("x", &a), lying("y", &b))
	var out bytes.Buffer
	_, err := Fetch(context.Background(), pool.Source(), tk, &out, FetchOptions{Parallel: 2})
	if !errors.Is(err, store.ErrBodyMismatch) || out.Len() != 0 {
		t.Fatalf("got %v with %d bytes written", err, out.Len())
	}
	// A second request finds nobody left to ask.
	if _, err := pool.Source()(context.Background(), [32]byte{1}); !errors.Is(err, ErrNoHolder) {
		t.Fatalf("after both were dropped: %v, want ErrNoHolder", err)
	}
}

func TestAPieceNobodyHoldsFailsAsNotFoundAndIsNotAnyonesFault(t *testing.T) {
	st := store.NewMemStore()
	tk, m := mustShare(t, st, pattern(4*1024), Options{PieceSize: 1024})
	missing := m.Pieces[2]
	notThat := func(cid [32]byte) bool { return cid != missing }
	pool, _ := NewPool(holderOf("a", st, notThat), holderOf("b", st, notThat))
	var out bytes.Buffer
	_, err := Fetch(context.Background(), pool.Source(), tk, &out, FetchOptions{Parallel: 3})
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("got %v, want store.ErrNotFound", err)
	}
	if out.Len() != 2*1024 || !bytes.Equal(out.Bytes(), pattern(4 * 1024)[:2*1024]) {
		t.Fatalf("output is %d bytes; want exactly the two pieces before the missing one", out.Len())
	}
	for _, r := range pool.Report() {
		if r.Dropped != nil {
			t.Fatalf("%s was dropped for not holding a piece", r.Name)
		}
	}
}

// The window bounds memory: while piece 0 is stuck, no more than Parallel
// pieces may be requested, because nothing can be written until piece 0 is.
func TestTheParallelWindowBoundsPiecesInMemory(t *testing.T) {
	st := store.NewMemStore()
	tk, m := mustShare(t, st, pattern(40*1024), Options{PieceSize: 1024})
	release := make(chan struct{})
	var mu sync.Mutex
	requested := map[[32]byte]bool{}
	src := func(ctx context.Context, cid [32]byte) ([]byte, error) {
		if cid == m.Pieces[0] {
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if cid != tk.SwarmID {
			mu.Lock()
			requested[cid] = true
			mu.Unlock()
		}
		return st.Get(cid)
	}
	const par = 5
	done := make(chan error, 1)
	var out bytes.Buffer
	go func() {
		_, err := Fetch(context.Background(), src, tk, &out, FetchOptions{Parallel: par})
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	n := len(requested)
	mu.Unlock()
	if n > par-1 { // piece 0 is still blocked inside src, so it is not counted yet
		t.Fatalf("%d pieces requested while piece 0 was stuck; the window is %d", n, par)
	}
	close(release)
	if err := <-done; err != nil || !bytes.Equal(out.Bytes(), pattern(40*1024)) {
		t.Fatalf("after release: %v", err)
	}
}

func TestParallelOutputIsByteIdenticalAtEveryBoundary(t *testing.T) {
	for _, size := range []int{0, 1, 1023, 1024, 1025, 7 * 1024, 7*1024 + 1, 33*1024 + 500} {
		data := pattern(size)
		st := store.NewMemStore()
		tk, _ := mustShare(t, st, data, Options{PieceSize: 1024})
		for _, par := range []int{0, 1, 2, 7, MaxParallel, MaxParallel * 4} {
			var out bytes.Buffer
			if _, err := Fetch(context.Background(), from(st), tk, &out, FetchOptions{Parallel: par}); err != nil || !bytes.Equal(out.Bytes(), data) {
				t.Fatalf("size %d parallel %d: %v", size, par, err)
			}
		}
	}
}

// A failure mid-fetch leaves a verified prefix, stops the other workers, and
// leaves no goroutine running.
func TestAParallelFailureStopsEverythingAndLeaksNothing(t *testing.T) {
	data := pattern(50 * 1024)
	st := store.NewMemStore()
	tk, m := mustShare(t, st, data, Options{PieceSize: 1024})
	bad := m.Pieces[20]
	src := func(ctx context.Context, cid [32]byte) ([]byte, error) {
		b, err := st.Get(cid)
		if err == nil && cid == bad {
			b[3] ^= 1
		}
		return b, err
	}
	before := runtime.NumGoroutine()
	for range 20 {
		var out bytes.Buffer
		_, err := Fetch(context.Background(), src, tk, &out, FetchOptions{Parallel: 6})
		if !errors.Is(err, store.ErrBodyMismatch) {
			t.Fatalf("got %v", err)
		}
		if out.Len() != 20*1024 || !bytes.Equal(out.Bytes(), data[:20*1024]) {
			t.Fatalf("wrote %d bytes; want exactly the 20 pieces before the bad one", out.Len())
		}
	}
	time.Sleep(50 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines went from %d to %d across 20 failed fetches", before, after)
	}
}

func TestCancellingAParallelFetchReturnsTheCancellation(t *testing.T) {
	st := store.NewMemStore()
	tk, _ := mustShare(t, st, pattern(64*1024), Options{PieceSize: 1024})
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int64
	src := func(c context.Context, cid [32]byte) ([]byte, error) {
		if calls.Add(1) == 10 {
			cancel()
		}
		return st.Get(cid)
	}
	_, err := Fetch(ctx, src, tk, io.Discard, FetchOptions{Parallel: 4})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if n := calls.Load(); n > 10+4 {
		t.Fatalf("%d requests made after cancellation at 10", n)
	}
}

func TestAPoolNeedsHoldersThatCanBeAsked(t *testing.T) {
	if _, err := NewPool(); err == nil {
		t.Fatal("an empty pool was accepted")
	}
	if _, err := NewPool(Holder{Name: "no-get"}); err == nil {
		t.Fatal("a holder with no Get was accepted")
	}
}

// Requests rotate, so with every holder holding everything, the load spreads.
func TestRequestsSpreadAcrossHoldersThatHoldEverything(t *testing.T) {
	st := store.NewMemStore()
	tk, _ := mustShare(t, st, pattern(30*1024), Options{PieceSize: 1024})
	pool, _ := NewPool(holderOf("a", st, nil), holderOf("b", st, nil), holderOf("c", st, nil))
	if _, err := Fetch(context.Background(), pool.Source(), tk, io.Discard, FetchOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, r := range pool.Report() {
		if r.Served < 9 || r.Served > 12 {
			t.Fatalf("%s served %d of 31 bodies; rotation should give each about a third", r.Name, r.Served)
		}
	}
}

// concurrency measures how many requests are inside the source at once.
type concurrency struct {
	cur, peak atomic.Int64
	hold      time.Duration
	st        store.Store
}

func (c *concurrency) source(ctx context.Context, cid [32]byte) ([]byte, error) {
	n := c.cur.Add(1)
	defer c.cur.Add(-1)
	for {
		p := c.peak.Load()
		if n <= p || c.peak.CompareAndSwap(p, n) {
			break
		}
	}
	time.Sleep(c.hold)
	return c.st.Get(cid)
}

// Parallel means pieces are really in flight together, and never more than the
// setting or MaxParallel, whichever is lower.
func TestParallelRequestsOverlapUpToTheWindowAndNoFurther(t *testing.T) {
	st := store.NewMemStore()
	tk, _ := mustShare(t, st, pattern(80*1024), Options{PieceSize: 1024})
	for _, tc := range []struct{ par, want int }{{1, 1}, {4, 4}, {MaxParallel * 4, MaxParallel}} {
		c := &concurrency{hold: 15 * time.Millisecond, st: st}
		if _, err := Fetch(context.Background(), c.source, tk, io.Discard, FetchOptions{Parallel: tc.par}); err != nil {
			t.Fatal(err)
		}
		if got := int(c.peak.Load()); got != tc.want {
			t.Fatalf("Parallel %d: %d requests overlapped at most, want exactly %d", tc.par, got, tc.want)
		}
	}
}

// When Fetch returns, it is finished: no worker is still asking a holder.
func TestNoRequestIsMadeAfterFetchReturns(t *testing.T) {
	st := store.NewMemStore()
	tk, m := mustShare(t, st, pattern(40*1024), Options{PieceSize: 1024})
	var returned atomic.Bool
	var late atomic.Int64
	bad := m.Pieces[5]
	src := func(ctx context.Context, cid [32]byte) ([]byte, error) {
		time.Sleep(10 * time.Millisecond)
		if returned.Load() {
			late.Add(1)
		}
		if cid == bad {
			return nil, store.ErrNotFound
		}
		return st.Get(cid)
	}
	_, err := Fetch(context.Background(), src, tk, io.Discard, FetchOptions{Parallel: 8})
	returned.Store(true)
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := late.Load(); n != 0 {
		t.Fatalf("%d request(s) reached a holder after Fetch returned", n)
	}
}
