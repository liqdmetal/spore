package store

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

func TestPutGet(t *testing.T) {
	s := NewMemStore()
	body := []byte("hello")
	// A FIXTURE MUST STORE A BODY UNDER THE ADDRESS IT HAS HASHES TO.
	// `[32]byte{1}` was never that address, so after MemStore.Get began
	// re-deriving the CID this arm failed for the FIXTURE's reason and not
	// the code's. Derived rather than relaxed: the assertion below is
	// unchanged.
	cid := crypto.CID(body)
	deadline := time.Now().Add(time.Hour)
	if err := s.Put(cid, body, deadline); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(cid)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("got %q", got)
	}
	if s.Len() != 1 {
		t.Fatalf("len = %d", s.Len())
	}
}

func TestExpired(t *testing.T) {
	s := NewMemStore()
	body := []byte("x")
	// A FIXTURE MUST STORE A BODY UNDER THE ADDRESS IT HASHES TO. `[32]byte{2}`
	// was never that address, so once MemStore.Put began refusing a misaddressed
	// body this arm failed for the FIXTURE's reason and not the code's. Derived
	// rather than relaxed: every assertion below is unchanged.
	cid := crypto.CID(body)
	deadline := time.Now().Add(-time.Second) // already past
	if err := s.Put(cid, body, deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(cid); !errors.Is(err, ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}
}

func TestNotFound(t *testing.T) {
	s := NewMemStore()
	if _, err := s.Get([32]byte{9}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestReap(t *testing.T) {
	s := NewMemStore()
	liveBody := []byte("a")
	deadBody := []byte("b")
	live := crypto.CID(liveBody)
	dead := crypto.CID(deadBody)
	_ = s.Put(live, liveBody, time.Now().Add(time.Hour))
	_ = s.Put(dead, deadBody, time.Now().Add(-time.Hour))
	if n := s.Reap(time.Now()); n != 1 {
		t.Fatalf("reaped %d, want 1", n)
	}
	if _, err := s.Get(live); err != nil {
		t.Fatalf("live body wrongly evicted: %v", err)
	}
	if s.Len() != 1 {
		t.Fatalf("len = %d, want 1", s.Len())
	}
}

func TestDelete(t *testing.T) {
	s := NewMemStore()
	// Derived, not a synthetic address: see TestExpired above for why the write
	// leg now refuses a body filed under an address it does not hash to.
	body := []byte("x")
	cid := crypto.CID(body)
	if err := s.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(cid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(cid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound after delete, got %v", err)
	}
}
