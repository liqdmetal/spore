package mailbox

// DELETE /body/<cid> answered 200 for a body that was never there.
//
// # WHAT WAS MEASURED
//
// internal/mailbox/http.go handled GET and DELETE in ONE switch on the same
// store. The GET leg mapped `store.ErrNotFound` to 404. The DELETE leg swallowed
// the same sentinel:
//
//	if err := m.st.Delete(cid); err != nil && !errors.Is(err, store.ErrNotFound) {
//	        http.Error(w, err.Error(), http.StatusInternalServerError)
//	        return
//	}
//	w.WriteHeader(http.StatusOK)
//
// so every outcome that was not a real store fault collapsed into 200. Driven on
// 2026-12-07 on DESKTOP-V52NF2O through the real mb.Handler() over httptest,
// with the body stored between the first and second call:
//
//	DELETE /body/<cid>   cid never stored        200 ""
//	DELETE /body/<cid>   cid present, removed    200 ""
//	DELETE /body/<cid>   the SAME cid again      200 ""
//
// Three different facts, one answer. A caller cannot distinguish a successful
// erase from a typo'd cid from an already-reaped body, and "200" is the only
// signal this surface offers.
//
// WHY IT IS NOT PEDANTRY HERE. `cmd/spore/doctorlive.go` reports its
// PUT/GET/DELETE probe as "round-trip clean" on a nil error from this call. With
// 200-for-absent, that probe cannot fail on a delete that deleted nothing -- the
// instrument has no failing state. That is this repository's standing defect
// class: a tool reporting success has not necessarily measured anything.
//
// THE WIRE CONTRACT ALREADY EXPECTED 404. `store.HTTPStore.Delete` accepts
// StatusOK OR StatusNotFound and treats both as success; `relaystore` accepts
// both; doctorlive's client turns either into nil. So 404-on-absent was the
// intended contract from the client side and only the server leg never emitted
// it.
//
// # WHY THIS PIN IS LOAD-BEARING
//
// The three arms below assert the STATUS CODE for each of the three facts above.
// On the pre-change tree all three return 200, so the second and third arms fail
// there. The by-value control reads the pinned pre-fix blob out of git and
// requires it to still carry the swallowing shape -- otherwise this file would be
// testing a tree that no longer contains the defect it describes.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/store"
)

// preFixHTTPBlob is internal/mailbox/http.go at HEAD when this pin was written,
// i.e. before the DELETE leg was split.
const preFixHTTPBlob = "be4d28e02badd1b3d5f4f4c03cc7b68813ebc89e"

// deleteStatus drives one DELETE /body/<cid> through the real handler and
// returns the status code, so each arm states a fact about the wire rather than
// about a helper.
func deleteStatus(t *testing.T, h http.Handler, cid [32]byte) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/body/%x", cid), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// TestDeletingABodyThatWasNeverStoredIsNotASuccess is the primary arm: an absent
// cid must answer 404, because 200 there is a claim that bytes were removed.
func TestDeletingABodyThatWasNeverStoredIsNotASuccess(t *testing.T) {
	m := openMailbox(t)
	h := m.Handler()
	cid := crypto.CID([]byte("a body that was never stored anywhere"))

	if got := deleteStatus(t, h, cid); got != http.StatusNotFound {
		t.Fatalf("DELETE of a cid the store never held answered %d, want %d.\n"+
			"A 200 here reports an erasure that did not happen, which is the one "+
			"thing this surface must not do.", got, http.StatusNotFound)
	}
}

// TestDeletingATwiceDistinguishesTheSecondFromTheFirst is the pair that matters
// operationally: the first delete ERASED something and must say so; the second
// found nothing and must say that instead.
func TestDeletingATwiceDistinguishesTheSecondFromTheFirst(t *testing.T) {
	m := openMailbox(t)
	h := m.Handler()
	body := []byte("a body that exists, then does not")
	cid := crypto.CID(body)
	if err := m.Store().Put(cid, body, time.Time{}); err != nil {
		t.Fatalf("seeding the store: %v", err)
	}

	if got := deleteStatus(t, h, cid); got != http.StatusOK {
		t.Fatalf("DELETE of a body that WAS present answered %d, want %d: a "+
			"successful erase must still report success", got, http.StatusOK)
	}
	if got := deleteStatus(t, h, cid); got != http.StatusNotFound {
		t.Fatalf("the SECOND DELETE of the same cid answered %d, want %d.\n"+
			"Both calls answering 200 makes an erase and a no-op identical on "+
			"the wire, which is what this pin exists to separate.", got, http.StatusNotFound)
	}
}

// TestAStoreFaultOnDeleteIsStillAServerError guards the other direction: making
// absent a 404 must not turn a REAL failure into one. A store that cannot remove
// the bytes is not a missing body and must stay a 500.
func TestAStoreFaultOnDeleteIsStillAServerError(t *testing.T) {
	m := openMailbox(t)
	failing := failingDeleteStore{Store: m.Store()}
	m.st = failing
	h := m.Handler()
	cid := crypto.CID([]byte("present but undeletable"))
	if err := m.Store().Put(cid, []byte("present but undeletable"), time.Time{}); err != nil {
		t.Fatalf("seeding: %v", err)
	}

	if got := deleteStatus(t, h, cid); got != http.StatusInternalServerError {
		t.Fatalf("a store fault on DELETE answered %d, want %d. Mapping every "+
			"non-200 outcome to 404 would hide a store that could not erase, "+
			"which is the failure this surface must keep loud.", got, http.StatusInternalServerError)
	}
}

// failingDeleteStore is honest about everything except Delete, where it reports a
// real fault. It exists so the 500 arm measures the handler rather than a mock
// that agrees with it. Embedding store.Store (and overriding ONLY Delete) keeps
// this from becoming a hand-copied reimplementation of the interface that could
// drift from it.
type failingDeleteStore struct {
	store.Store
}

func (f failingDeleteStore) Delete(cid [32]byte) error {
	return fmt.Errorf("simulated substrate failure: refusing to erase %x", cid[:4])
}

// TestThePreFixBlobCarriedTheSwallowingShape is the by-value control. Without it
// the three arms above could be testing a handler that never had the defect, and
// a pin aimed at the wrong artifact proves nothing.
func TestThePreFixBlobCarriedTheSwallowingShape(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", preFixHTTPBlob).Output()
	if err != nil {
		t.Skipf("pre-fix blob %s not readable here: %v", preFixHTTPBlob, err)
	}
	src := string(out)

	// The exact pre-fix spelling: the sentinel is excluded from the error test,
	// so a not-found falls through to WriteHeader(200).
	preFixShape := "if err := m.st.Delete(cid); err != nil && !errors.Is(err, store.ErrNotFound) {"
	if !strings.Contains(src, preFixShape) {
		t.Fatalf("the pinned blob does not carry the pre-fix DELETE shape, so this "+
			"control cannot demonstrate the defect. blob=%s", preFixHTTPBlob)
	}
	// And it must NOT already distinguish not-found into a 404.
	if strings.Contains(src, "if errors.Is(err, store.ErrNotFound) {\n\t\t\t\thttp.NotFound(w, r)") {
		t.Fatalf("the pinned blob already carries the fix, so it is not a negative "+
			"control. blob=%s", preFixHTTPBlob)
	}
}
