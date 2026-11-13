package ratchetwire

import (
	"bytes"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/store"
)

// decryptedSequence decrypts frames in ratchet order on a throwaway clone of the
// session, so the test observes the wire without advancing the endpoint.
func decryptedSequence(t *testing.T, ep *Endpoint, body *store.MemStore, ptrs []Pointer) [][]byte {
	t.Helper()
	type item struct {
		n uint32
		f Frame
	}
	items := make([]item, 0, len(ptrs))
	var sid [8]byte
	for _, p := range ptrs {
		f := mustFrame(t, body, p)
		sid = f.SessionID
		items = append(items, item{n: f.Message.Header.N, f: f})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].n < items[j].n })
	state, err := ep.Sessions.Export(sid)
	journalMust(t, err)
	clone, err := ratchet.ImportState(state)
	journalMust(t, err)
	defer clone.Erase()
	out := make([][]byte, 0, len(items))
	for _, it := range items {
		plain, err := clone.DecryptWithDeadline(it.f.Message, it.f.DeadlineTime())
		journalMust(t, err)
		out = append(out, plain)
	}
	return out
}

// Concurrent Advertise calls on one session emit exactly one capability frame.
func TestConcurrentAdvertiseEmitsOneCapabilityFrame(t *testing.T) {
	sender, peer, sid, body := capSession(t)
	before := body.Len()

	const goroutines = 8
	var wg sync.WaitGroup
	oks := make([]bool, goroutines)
	errs := make([]error, goroutines)
	ptrs := make([]Pointer, goroutines)
	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ptrs[i], _, oks[i], errs[i] = sender.Advertise(sid, time.Now().Add(time.Hour))
		}(i)
	}
	close(start)
	wg.Wait()

	emitted := 0
	var advPtr Pointer
	for i := range oks {
		journalMust(t, errs[i])
		if oks[i] {
			emitted++
			advPtr = ptrs[i]
		}
	}
	if emitted != 1 {
		t.Fatalf("concurrent Advertise emitted %d capability frames, want 1", emitted)
	}
	if grew := body.Len() - before; grew != 1 {
		t.Fatalf("body store grew by %d frames, want exactly 1 capability frame", grew)
	}
	// The peer reads exactly one capability frame, and the session then pads.
	if got, err := peer.ReceiveNext(advPtr, time.Now()); err != nil || !IsControlMessage(got) {
		t.Fatalf("peer did not receive the single capability frame: %q err=%v", got, err)
	}
}

// Mixing Advertise and SendNext concurrently: exactly one capability frame, and
// no padded frame may precede it in ratchet order.
func TestConcurrentAdvertiseAndSendNeverPadsEarly(t *testing.T) {
	sender, peer, sid, body := capSession(t)
	advertise(t, peer, sender, sid)

	const n = 8
	ptrs := make([]Pointer, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if i%2 == 0 {
				p, _, ok, err := sender.Advertise(sid, time.Now().Add(time.Hour))
				if ok {
					ptrs[i] = p
				}
				errs[i] = err
				return
			}
			ptrs[i], _, errs[i] = sender.SendNext(sid, []byte("racing payload"), time.Now().Add(time.Hour))
		}(i)
	}
	close(start)
	wg.Wait()

	live := ptrs[:0]
	for i := range errs {
		journalMust(t, errs[i])
		if ptrs[i] != (Pointer{}) {
			live = append(live, ptrs[i])
		}
	}
	seq := decryptedSequence(t, peer, body, live)
	advertised := false
	caps := 0
	for _, plain := range seq {
		switch {
		case IsControlMessage(plain):
			caps++
			advertised = true
		case isPaddedFrame(plain):
			if !advertised {
				t.Fatal("padded frame precedes the capability frame in ratchet order")
			}
		}
	}
	if caps != 1 {
		t.Fatalf("observed %d capability frames in ratchet order, want 1", caps)
	}
}

// Reopening a durable session repeatedly must neither lose nor duplicate the
// recorded advertisement.
// Concurrent Advertise on a durable endpoint emits one capability frame and
// records it durably: the reopened endpoint neither repeats nor forgets it.
func TestDurableConcurrentAdvertiseSingleFrame(t *testing.T) {
	body := store.NewMemStore()
	b, spk := bytes.Repeat([]byte{22}, 32), bytes.Repeat([]byte{33}, 32)
	bundle, err := ratchet.BuildBundle(b, spk, 1, nil, 0)
	journalMust(t, err)
	pin, err := secure.SigPubOf(b)
	journalMust(t, err)
	newEP := func() *DurableEndpoint {
		states, err := NewFileStateStore(t.TempDir(), bytes.Repeat([]byte{9}, 32))
		journalMust(t, err)
		ep, err := NewDurableEndpoint(body, states, time.Now())
		journalMust(t, err)
		return ep
	}
	sender, peer := newEP(), newEP()
	ptr, _, sid, err := sender.SendFirstSession(bytes.Repeat([]byte{11}, 32), bundle, pin, []byte("bootstrap"), time.Now().Add(time.Hour))
	journalMust(t, err)
	if _, err := peer.ReceiveFirst(b, spk, nil, mustFrame(t, body, ptr), nil); err != nil {
		t.Fatalf("peer receive init: %v", err)
	}
	before := body.Len()

	const goroutines = 8
	var wg sync.WaitGroup
	oks := make([]bool, goroutines)
	errs := make([]error, goroutines)
	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, _, oks[i], errs[i] = sender.Advertise(sid, time.Now().Add(time.Hour))
		}(i)
	}
	close(start)
	wg.Wait()

	emitted := 0
	for i := range oks {
		journalMust(t, errs[i])
		if oks[i] {
			emitted++
		}
	}
	if emitted != 1 {
		t.Fatalf("concurrent durable Advertise emitted %d capability frames, want 1", emitted)
	}
	if grew := body.Len() - before; grew != 1 {
		t.Fatalf("body store grew by %d frames, want 1", grew)
	}
	reopened := reopenJournal(t, sender)
	if !reopened.Sessions.hasAdvertised(sid) {
		t.Fatal("reopened endpoint lost the advertisement recorded by the concurrent winner")
	}
	if _, _, ok, err := reopened.Advertise(sid, time.Now().Add(time.Hour)); err != nil || ok {
		t.Fatalf("reopened endpoint duplicated the advertisement (ok=%v err=%v)", ok, err)
	}
}
