package relay

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/store"
)

// A BODY THE RELAY SERVED WITHOUT CHECKING IT HASHED TO ITS CID.
//
// THE DEFECT, MEASURED 2026-12-20 at 82dd290d on this box
// -------------------------------------------------------
// The push path has always verified content-addressing: handlePush refuses a
// body whose sha256 != the cid with 400 (audit C3). Nothing verified on the way
// OUT. Driven through the real handlePull over a store that returns bytes which
// do not hash to the requested cid:
//
//	GET /relay/<cid>  ->  status 200, 27 bytes, "A COMPLETELY DIFFERENT BODY"
//
// and PullFromRelay on the client side hands those bytes straight back with no
// check of its own, so the wrong body reached the caller as if it were the body
// it asked for.
//
// WHY IT IS REACHABLE even though push verifies: the store is exactly the
// component that can change its answer between the push and the pull. A
// DiskStore with a corrupted or swapped file, an HTTPStore carrying the wrong
// object, or a MultiStore falling through to a leg that returns different bytes
// all produce this. Verification at push time proves what was STORED, never what
// is SERVED.
//
// T6 in ROADMAP-PRODUCTION.md is the bar: "a body is accepted only if
// sha256(body) == the CID the pointer references. No body is served because it
// looks like the right size or the relay said so." The second clause is this
// fix -- the relay must not be able to say so.

// mismatchedStore satisfies store.Store but always returns bytes that do NOT
// hash to the cid it was asked for. It models corruption BELOW the relay.
type mismatchedStore struct{ liar []byte }

func (s *mismatchedStore) Put([32]byte, []byte, time.Time) error { return nil }
func (s *mismatchedStore) Get([32]byte) ([]byte, error)          { return s.liar, nil }
func (s *mismatchedStore) Delete([32]byte) error                 { return nil }
func (s *mismatchedStore) Reap(time.Time) int                    { return 0 }
func (s *mismatchedStore) Len() int                              { return 1 }

func liars(t *testing.T) ([32]byte, []byte, []byte) {
	t.Helper()
	good := []byte("the real body for this cid")
	liar := []byte("A COMPLETELY DIFFERENT BODY")
	cid := crypto.CID(good)
	if crypto.CID(liar) == cid {
		t.Fatal("fixture error: the two bodies collide, so this arm cannot bite")
	}
	return cid, good, liar
}

func TestPullRefusesABodyThatDoesNotHashToItsCID(t *testing.T) {
	cid, _, liar := liars(t)
	r := New(&mismatchedStore{liar: liar})
	w := httptest.NewRecorder()
	r.handlePull(w, cid)
	if w.Code == http.StatusOK {
		t.Fatalf("handlePull served 200 over a body that does not hash to the "+
			"requested cid; body=%q", w.Body.String())
	}
	if strings.Contains(w.Body.String(), string(liar)) {
		t.Fatalf("the refusal echoed the mismatched body back: %q", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "does not hash") {
		t.Fatalf("the refusal does not name the cause, so an operator cannot "+
			"tell corruption from a missing body: %q", w.Body.String())
	}
}

func TestPullStillServesAMatchingBody(t *testing.T) {
	// CONTROL. Refusing everything would satisfy the arm above and break the
	// relay. A guard that never lets a good body through is not a fix.
	good := []byte("the real body for this cid")
	cid := crypto.CID(good)
	mem := store.NewMemStore()
	if err := mem.Put(cid, good, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("seed: %v", err)
	}
	r := New(mem)
	w := httptest.NewRecorder()
	r.handlePull(w, cid)
	if w.Code != http.StatusOK {
		t.Fatalf("a stored body that DOES hash to its cid was refused: %d %q",
			w.Code, w.Body.String())
	}
	if w.Body.String() != string(good) {
		t.Fatalf("served %q, want %q", w.Body.String(), string(good))
	}
}

func TestPullStillReportsAMissingBodyAsNotFound(t *testing.T) {
	// CONTROL. Absence is the store's error path, not an egress mismatch; the
	// two remedies are opposite (retry/push again vs investigate the store), so
	// collapsing them into one status would be the same defect one layer up.
	r := New(store.NewMemStore())
	w := httptest.NewRecorder()
	r.handlePull(w, crypto.CID([]byte("never stored")))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing body status = %d, want 404", w.Code)
	}
}

func TestOverRealHTTPAPullOfACorruptedBodyIsNot200(t *testing.T) {
	// End to end through the served handler rather than calling handlePull, so
	// the status the CLIENT sees is the thing asserted.
	cid, _, liar := liars(t)
	r := New(&mismatchedStore{liar: liar})
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()

	res, err := http.Get(srv.URL + "/relay/" + hexOf(cid))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK {
		t.Fatalf("GET /relay/<cid> over a corrupted store returned 200")
	}
}

func TestForwardRefusesToPropagateAMismatchedBody(t *testing.T) {
	// The forward leg is an egress too. Forwarding a mismatched body would move
	// the corruption downstream and make the mailbox hold a lie it never made.
	cid, _, liar := liars(t)
	var hits int
	var got string
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits++
		buf := make([]byte, 4096)
		n, _ := req.Body.Read(buf)
		got = string(buf[:n])
		w.WriteHeader(http.StatusOK)
	}))
	defer dest.Close()

	r := New(&mismatchedStore{liar: liar})
	r.SetAllowedDests([]string{dest.URL})
	p := &pending{dest: dest.URL, deadline: time.Now().Add(time.Hour)}
	done := r.forwardOne(t.Context(), cid, p)

	if hits != 0 {
		t.Fatalf("the relay forwarded %d request(s) carrying %q for a cid it does "+
			"not match", hits, got)
	}
	if !done {
		t.Fatalf("a mismatched body was left to be RETRIED; no number of retries " +
			"makes it match, so retrying only burns the burn deadline")
	}
}

func TestForwardStillSendsAMatchingBody(t *testing.T) {
	// CONTROL for the arm above: it must not be satisfied by a forwarder that
	// never sends anything.
	good := []byte("the real body for this cid")
	cid := crypto.CID(good)
	var got string
	var hits int
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits++
		buf := make([]byte, 4096)
		n, _ := req.Body.Read(buf)
		got = string(buf[:n])
		w.WriteHeader(http.StatusOK)
	}))
	defer dest.Close()

	mem := store.NewMemStore()
	if err := mem.Put(cid, good, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("seed: %v", err)
	}
	r := New(mem)
	r.SetAllowedDests([]string{dest.URL})
	p := &pending{dest: dest.URL, deadline: time.Now().Add(time.Hour)}
	if !r.forwardOne(t.Context(), cid, p) {
		t.Fatalf("a matching body failed to forward")
	}
	if hits != 1 || got != string(good) {
		t.Fatalf("hits=%d got=%q, want 1 and %q", hits, got, string(good))
	}
}

// hexOf renders a cid the way the HTTP path does, so this file does not depend
// on a helper another test file might rename.
func hexOf(c [32]byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range c {
		out[i*2] = h[b>>4]
		out[i*2+1] = h[b&0x0f]
	}
	return string(out)
}
