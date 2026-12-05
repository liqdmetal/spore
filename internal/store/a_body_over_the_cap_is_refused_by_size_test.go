package store

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

// An over-cap body must be refused as a SIZE, not as a hash mismatch -- and the
// stated 64 KiB cap must actually be 64 KiB.
//
// MEASURED 2026-12-21 on DESKTOP-V52NF2O through the real handler over a
// MemStore, every request carrying the HONEST cid for the body it sent:
//
//	body bytes   status   what the store kept
//	65536        200      65536          (correct)
//	65537        200      65537   <- OVER THE STATED CAP
//	65538        400 "body sha256 != cid"  <- wrong cause
//	102400       400 "body sha256 != cid"  <- wrong cause
//	204800       400 "body sha256 != cid"  <- wrong cause
//
// TWO FAULTS FROM ONE LINE. `io.LimitReader(r.Body, maxBody+1)` silently stopped
// one byte past the cap, so a longer body arrived TRUNCATED and then failed the
// hash check -- the handler answered "body sha256 != cid", blaming a client's
// arithmetic for a cut the SERVER made, and the sender could not learn the real
// limit. And because the limit was maxBody+1, a body of exactly 65,537 bytes was
// read in full, hashed to the supplied cid, and STORED: the documented cap was
// really 65,537.
//
// WHY THIS IS A BAR AND NOT A TIDY-UP: content addressing is this store's
// integrity story and the cap is its resource story. Answering one question with
// the other question's error is the class this package keeps closing (371e593 on
// the read leg, d18ae83 on the write leg).
func TestABodyOverTheCapIsRefusedBySizeNotByHash(t *testing.T) {
	const cap = 64 << 10

	newServer := func(t *testing.T) (*Server, *MemStore) {
		t.Helper()
		st := NewMemStore()
		srv := NewServer(st, time.Hour)
		t.Cleanup(srv.Stop)
		return srv, st
	}

	// put sends `body` under its OWN cid -- the request is always honest, so
	// nothing but size can justify a refusal.
	put := func(t *testing.T, srv *Server, st *MemStore, body []byte) (int, string, int) {
		t.Helper()
		cid := crypto.CID(body)
		req := httptest.NewRequest(http.MethodPut,
			fmt.Sprintf("/body/%x", cid[:]), bytes.NewReader(body))
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		kept, _ := st.Get(cid)
		return w.Code, strings.TrimSpace(w.Body.String()), len(kept)
	}

	// --- the cap is the cap --------------------------------------------------
	t.Run("a body of exactly the cap is accepted and kept whole", func(t *testing.T) {
		srv, st := newServer(t)
		body := bytes.Repeat([]byte("A"), cap)
		code, msg, kept := put(t, srv, st, body)
		if code != http.StatusOK {
			t.Fatalf("a body of exactly %d bytes must be accepted, got %d %q",
				cap, code, msg)
		}
		if kept != cap {
			t.Fatalf("a body of %d bytes was accepted but %d bytes were kept",
				cap, kept)
		}
	})

	// --- the defect this pin exists for --------------------------------------
	t.Run("a body one byte over the cap is refused, not stored", func(t *testing.T) {
		srv, st := newServer(t)
		body := bytes.Repeat([]byte("A"), cap+1)
		code, msg, kept := put(t, srv, st, body)
		if code == http.StatusOK {
			t.Fatalf("a body of %d bytes (%d over the cap) was ACCEPTED and "+
				"%d bytes kept -- the stated cap is not the real cap",
				len(body), len(body)-cap, kept)
		}
		if code != http.StatusRequestEntityTooLarge {
			t.Fatalf("an over-cap body must be 413, got %d %q", code, msg)
		}
		if kept != 0 {
			t.Fatalf("a refused body must not be stored, but %d bytes were kept",
				kept)
		}
	})

	// --- the cause must be true ----------------------------------------------
	t.Run("the refusal names the size and never blames the cid", func(t *testing.T) {
		srv, st := newServer(t)
		body := bytes.Repeat([]byte("A"), cap+2)
		code, msg, _ := put(t, srv, st, body)
		if code != http.StatusRequestEntityTooLarge {
			t.Fatalf("want 413, got %d %q", code, msg)
		}
		// The old answer was "body sha256 != cid" for a body that hashed
		// PERFECTLY. Asserting its absence is the whole point: a message that
		// blames the wrong party is the defect, not a cosmetic detail.
		if strings.Contains(msg, "sha256") {
			t.Fatalf("an honest over-cap body was still blamed for its hash: %q",
				msg)
		}
		// and it must state the limit so the sender can comply. The body's TRUE
		// length is not knowable here -- the reader stopped at maxBody+1 -- so
		// the message says "at least" and my first version of this arm demanded
		// the exact figure, which the server cannot have. That was my assertion
		// being wrong, not the code, and it is why the arm reads as it does now.
		if !strings.Contains(msg, fmt.Sprint(cap)) {
			t.Fatalf("the refusal must state the limit %d, got %q", cap, msg)
		}
		if !strings.Contains(msg, "at least") {
			t.Fatalf("the refusal must not claim an exact length it cannot know; "+
				"want an 'at least' qualifier, got %q", msg)
		}
		if strings.Contains(msg, fmt.Sprint(len(body))) {
			t.Fatalf("the refusal fabricated the exact body length %d from a "+
				"truncated read: %q", len(body), msg)
		}
	})

	// --- a much larger body must reach the same verdict ----------------------
	for _, n := range []int{cap + 3, 100 << 10, 200 << 10} {
		n := n
		t.Run(fmt.Sprintf("a body of %d bytes is refused by size", n), func(t *testing.T) {
			srv, st := newServer(t)
			body := bytes.Repeat([]byte("C"), n)
			code, msg, _ := put(t, srv, st, body)
			if code != http.StatusRequestEntityTooLarge {
				t.Fatalf("want 413 for %d bytes, got %d %q", n, code, msg)
			}
			if strings.Contains(msg, "sha256") {
				t.Fatalf("blamed the hash for a size refusal: %q", msg)
			}
		})
	}

	// --- a genuinely wrong hash must still be blamed for its hash ------------
	// The fix must not swallow the integrity check it sits in front of.
	t.Run("a wrong hash is still a hash failure, not a size failure", func(t *testing.T) {
		srv, st := newServer(t)
		body := []byte("the real body")
		wrong := crypto.CID([]byte("a different body"))
		req := httptest.NewRequest(http.MethodPut,
			fmt.Sprintf("/body/%x", wrong[:]), bytes.NewReader(body))
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("a mismatched hash must be 400, got %d", w.Code)
		}
		if !strings.Contains(w.Body.String(), "sha256") {
			t.Fatalf("a mismatched hash must name the hash, got %q",
				w.Body.String())
		}
		if _, err := st.Get(wrong); err == nil {
			t.Fatal("a body with a mismatched hash must not be stored")
		}
	})
}
