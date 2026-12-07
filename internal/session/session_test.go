package session

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/anchor"
	"github.com/liqdmetal/spore/internal/store"
)

func TestSendReceive(t *testing.T) {
	st := store.NewMemStore()
	alice, err := New(st)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := New(st)
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("top secret meeting notes")
	a, err := alice.Send(bob.PublicKey(), msg, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := bob.Receive(a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatalf("got %q", pt)
	}
}

func TestGraceWindowAfterRotation(t *testing.T) {
	st := store.NewMemStore()
	alice, _ := New(st)
	bob, _ := New(st)

	// Alice encrypts to Bob's ORIGINAL key, then Bob rotates.
	msg := []byte("in flight during rotation")
	a, err := alice.Send(bob.PublicKey(), msg, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.Rotate(); err != nil {
		t.Fatal(err)
	}
	// Still decrypts via the grace key.
	pt, err := bob.Receive(a)
	if err != nil {
		t.Fatalf("grace window failed: %v", err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatalf("got %q", pt)
	}
}

func TestBurnRejectsRead(t *testing.T) {
	st := store.NewMemStore()
	alice, _ := New(st)
	bob, _ := New(st)

	a, err := alice.Send(bob.PublicKey(), []byte("burned"), 10*time.Millisecond, false)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := bob.Receive(a); err == nil {
		t.Fatal("expected burn rejection")
	}
}

// tamperingStore is a Store whose Get hands back a body with one byte flipped.
//
// IT EXISTS BECAUSE THE OLD FIXTURE TAMPERED THROUGH Put, AND PUT NOW REFUSES
// THAT. The arm below used to do `ct[0] ^= 0xff; st.Put(a.CID, ct)`, which filed
// a body under an address it does not hash to -- exactly the state
// store.ErrPutBodyMismatch exists to stop. So the tampered bytes never landed,
// Get returned the ORIGINAL ciphertext, decryption succeeded, and the arm failed
// for the fixture's reason rather than the code's.
//
// The subject here is NOT "Put accepts a lie" (that is pinned in internal/store
// by a write-leg guard with a by-value control). The subject is what session
// does when the bytes it reads back are not the bytes that were sealed -- a
// corrupted or substituted body arriving from any substrate, which is the case
// the AEAD's integrity claim actually guards. Handing the tamper in on the READ
// side is the honest way to construct it once the write side refuses.
type tamperingStore struct {
	*store.MemStore
	mu    sync.Mutex
	flips map[[32]byte]bool
}

func newTamperingStore() *tamperingStore {
	return &tamperingStore{MemStore: store.NewMemStore(), flips: map[[32]byte]bool{}}
}

// tamper marks cid so every subsequent Get returns one flipped byte.
func (s *tamperingStore) tamper(cid [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flips[cid] = true
}

func (s *tamperingStore) Get(cid [32]byte) ([]byte, error) {
	body, err := s.MemStore.Get(cid)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	flip := s.flips[cid]
	s.mu.Unlock()
	if !flip || len(body) == 0 {
		return body, nil
	}
	body[0] ^= 0xff
	return body, nil
}

func TestTamperedBodyFails(t *testing.T) {
	st := newTamperingStore()
	alice, _ := New(st)
	bob, _ := New(st)

	a, err := alice.Send(bob.PublicKey(), []byte("integrity matters"), time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	// The sealed body must be readable FIRST, or a failure below would be
	// indistinguishable from a store that never held it.
	if _, err := st.MemStore.Get(a.CID); err != nil {
		t.Fatalf("instrument: the sealed body was never stored: %v", err)
	}
	st.tamper(a.CID)

	if _, err := bob.Receive(a); err == nil {
		t.Fatal("expected AEAD tamper failure")
	}
}

func TestWrongRecipientCannotRead(t *testing.T) {
	st := store.NewMemStore()
	alice, _ := New(st)
	bob, _ := New(st)
	charlie, _ := New(st)

	a, err := alice.Send(bob.PublicKey(), []byte("for bob only"), time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := charlie.Receive(a); err == nil {
		t.Fatal("charlie should not decrypt bob's message")
	}
}

func TestAckFlag(t *testing.T) {
	st := store.NewMemStore()
	alice, _ := New(st)
	bob, _ := New(st)
	a, err := alice.Send(bob.PublicKey(), []byte("x"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	if a.Flags&anchor.FlagAckRequested == 0 {
		t.Fatal("ack flag not set")
	}
}

func TestRejectNonMessageAnchor(t *testing.T) {
	st := store.NewMemStore()
	bob, _ := New(st)
	a := &anchor.Anchor{Kind: anchor.KindAck}
	if _, err := bob.Receive(a); err == nil {
		t.Fatal("expected non-message rejection")
	}
}

func TestRestoreFromPriv(t *testing.T) {
	st := store.NewMemStore()
	bob, _ := New(st)
	priv := bob.PrivKey()

	alice, _ := New(st)
	msg := []byte("recovered after restart")
	a, err := alice.Send(bob.PublicKey(), msg, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate restart: restore Bob from his persisted key.
	bob2, err := NewFromPriv(st, priv)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := bob2.Receive(a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatalf("got %q", pt)
	}
}
