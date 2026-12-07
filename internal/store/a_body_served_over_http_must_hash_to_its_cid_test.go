package store

// A BODY WRITTEN OVER HTTP MUST HASH TO THE CID IT IS SERVED UNDER.
//
// THE MEASURED DEFECT
// -------------------
// `Server.PUT` verified the sender's bytes (`crypto.CID(body) != cid` -> 400),
// every remote substrate verified on its own read leg (httpstore.go,
// ipfsstore.go, irohstore.go, multistore.go), and the relay verified BOTH of
// its egress legs in `verifyEgressBody`. The HTTP read boundary in the middle
// of all of them verified NOTHING: it wrote whatever `s.store.Get(cid)`
// returned, because a Get that returned bytes was read as a Get that returned
// THE bytes.
//
// MEASURED 2026-12-06 on DESKTOP-V52NF2O through the real `Server.Handler()`
// over a substrate that serves bytes not hashing to the address asked for:
//
//	GET /body/<cid>  ->  status=200  cause=""  body="garbage the substrate invented"
//
// So the one leg every mailbox, daemon and peerstore read passes through
// handed unverified substrate bytes to the wire and called it mail. The
// recipient's next move is to DECRYPT it.
//
// WHY THIS IS THE RIGHT LAYER. This is the single place every substrate passes
// through, so the check covers the ones that do not exist yet, and it makes
// the answer uniform: a DiskStore that notices its own corruption and a
// substrate that notices nothing now answer the recipient identically, because
// the recipient's remedy does not depend on which layer was honest enough to
// object.
//
// 500 WITH THE CAUSE HEADER, matching both the ErrBodyMismatch arm a few lines
// below and the PUT-side precedent: the substrate's copy is wrong, which is a
// server fault and not the client's request. The bytes are NOT written -- a
// refusal that hands back the body it refused is not a refusal.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

// getLegLiar is a substrate that serves bytes which do not hash to the address
// asked for. Named apart from the package's existing `lyingStore` fixture so
// neither shadows the other.
type getLegLiar struct{ lie []byte }

func (l *getLegLiar) Put([32]byte, []byte, time.Time) error { return nil }
func (l *getLegLiar) Get([32]byte) ([]byte, error)          { return l.lie, nil }
func (l *getLegLiar) Delete([32]byte) error                 { return nil }
func (l *getLegLiar) Reap(time.Time) int                    { return 0 }
func (l *getLegLiar) Len() int                              { return 1 }

// getLegHonest returns exactly the body it was given, keyed by its own CID.
type getLegHonest struct{ body []byte }

func (h *getLegHonest) Put([32]byte, []byte, time.Time) error { return nil }
func (h *getLegHonest) Get(cid [32]byte) ([]byte, error) {
	if crypto.CID(h.body) != cid {
		return nil, ErrNotFound
	}
	return h.body, nil
}
func (h *getLegHonest) Delete([32]byte) error { return nil }
func (h *getLegHonest) Reap(time.Time) int    { return 0 }
func (h *getLegHonest) Len() int              { return 1 }

const (
	// getLegName is the arm the overlay control re-runs on the pinned pre-fix
	// tree. A `-run` matching nothing prints "no tests to run", exits 0, and
	// reads as a pass over an assertion that never executed.
	getLegName = "TestABodyServedOverHTTPMustHashToItsCID"

	// preFixHTTPServerSHA is internal/store/httpserver.go BEFORE this change,
	// pinned as a literal blob. A tree lookup (`<rev>:path`) would drift with
	// every commit; the control must measure the same bytes forever.
	preFixHTTPServerSHA = "142d4809435c4c0c06b4c9e79fe9bae0e2772a45"
)

// getLegRequest drives the real handler and returns the recorded response.
func getLegRequest(t *testing.T, st Store, cid [32]byte) *httptest.ResponseRecorder {
	t.Helper()
	srv := NewServer(st, time.Hour)
	defer srv.Stop()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(
		http.MethodGet, "/body/"+hex.EncodeToString(cid[:]), nil))
	return rec
}

// ------------------------------------------------------------------- guards

// TestABodyServedOverHTTPMustHashToItsCID is the guard the defect fails.
func TestABodyServedOverHTTPMustHashToItsCID(t *testing.T) {
	lie := []byte("garbage the substrate invented")
	cid := crypto.CID([]byte("the body the sender actually stored"))
	if crypto.CID(lie) == cid {
		t.Fatal("the fixture body hashes to the requested CID, so no substrate " +
			"lies and this arm never reaches the refusal")
	}

	rec := getLegRequest(t, &getLegLiar{lie: lie}, cid)

	if rec.Code == http.StatusOK {
		t.Fatalf("the server served %d unverified bytes as mail (status 200); the "+
			"recipient's next move is to decrypt them", rec.Body.Len())
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500: the substrate's own copy is wrong, which is "+
			"a server fault and not the client's request", rec.Code)
	}
	if got := rec.Body.String(); strings.Contains(got, string(lie)) {
		t.Fatalf("the refusal echoed the bytes it refused (%q); a refusal that "+
			"hands back the body is not a refusal", got)
	}
}

// TestTheRefusalCarriesTheMachineReadableCause pins the half a program reads.
// The client cannot be expected to parse a prose 500 body, and "the bytes were
// wrong" and "the server broke" want opposite remedies.
func TestTheRefusalCarriesTheMachineReadableCause(t *testing.T) {
	cid := crypto.CID([]byte("the body the sender actually stored"))
	rec := getLegRequest(t, &getLegLiar{lie: []byte("not it")}, cid)

	if cause := rec.Header().Get(CauseHeader); cause != CauseBodyMismatch {
		t.Fatalf("%s=%q, want %q: the client has no machine-readable cause to map",
			CauseHeader, cause, CauseBodyMismatch)
	}
}

// TestAMismatchIsNotReportedAsNotFound keeps the two refusal classes apart.
// They want opposite remedies -- a mismatch says distrust or replace this
// substrate, a 404 says the body is gone and go elsewhere -- so collapsing them
// would send the recipient down the wrong path.
func TestAMismatchIsNotReportedAsNotFound(t *testing.T) {
	cid := crypto.CID([]byte("the body the sender actually stored"))
	rec := getLegRequest(t, &getLegLiar{lie: []byte("not it")}, cid)

	if rec.Code == http.StatusNotFound {
		t.Fatal("a served-but-wrong body was answered 404: that reads as 'this " +
			"store does not have it', so the recipient would stop looking while " +
			"the store is in fact lying about what it holds")
	}
	if rec.Code == http.StatusGone {
		t.Fatal("a served-but-wrong body was answered 410 (expired): the " +
			"retention decision is final, so the recipient would never retry")
	}
}

// TestAnHonestBodyIsStillServed is the CONTROL ON THE FIX, and without it every
// guard above would pass on a handler that refused everything -- which would
// destroy the messenger rather than protect it.
func TestAnHonestBodyIsStillServed(t *testing.T) {
	body := []byte("a body that really is under this address")
	cid := crypto.CID(body)

	rec := getLegRequest(t, &getLegHonest{body: body}, cid)

	if rec.Code != http.StatusOK {
		t.Fatalf("an honest body answered %d, not 200: the read boundary now "+
			"refuses valid mail", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), body) {
		t.Fatalf("served %q, want %q", rec.Body.Bytes(), body)
	}
}

// TestAMismatchIsRefusedEvenWhenTheBodyIsTheRightLength keeps the check on the
// HASH rather than on a shape. A substituted body of identical length is the
// interesting attack, and a length check would wave it through.
func TestAMismatchIsRefusedEvenWhenTheBodyIsTheRightLength(t *testing.T) {
	real := []byte("0123456789abcdef")
	cid := crypto.CID(real)
	substituted := []byte("fedcba9876543210") // same length, different bytes
	if crypto.CID(substituted) == cid {
		t.Fatal("fixture does not substitute anything")
	}

	rec := getLegRequest(t, &getLegLiar{lie: substituted}, cid)

	if rec.Code == http.StatusOK {
		t.Fatal("a substituted body of exactly the right length was served: the " +
			"check is on shape rather than on content")
	}
}

// ------------------------------------------- NEGATIVE CONTROL, by value

// TestTheHTTPGuardFailsOnThePinnedPreFixTree proves the guard above is
// load-bearing rather than vacuous: the SAME arm, run against the pinned
// pre-fix blob through `go test -overlay`, must go red.
func TestTheHTTPGuardFailsOnThePinnedPreFixTree(t *testing.T) {
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}

	preFix, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixHTTPServerSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixHTTPServerSHA, err)
	}

	// THE CONTROL'S SUBJECT MUST BE THE PRE-FIX TREE. If the pin ever names the
	// fixed file the control silently stops bounding anything.
	if !strings.Contains(string(preFix), "_, _ = w.Write(body)") {
		t.Fatalf("the pinned blob does not carry the pre-fix write this defect "+
			"shipped, so it is not the same file: %s", preFixHTTPServerSHA[:12])
	}
	if strings.Contains(string(preFix), "stored body does not hash to the requested cid") {
		t.Fatalf("the pinned blob already carries this fix, so the control "+
			"measures the repaired tree and proves nothing: %s",
			preFixHTTPServerSHA[:12])
	}

	work := t.TempDir()
	dest := filepath.Join(work, "httpserver_pre.go")
	if err := os.WriteFile(dest, preFix, 0o600); err != nil {
		t.Fatalf("write pinned httpserver.go: %v", err)
	}
	replace := map[string]string{
		filepath.Join(root, "internal", "store", "httpserver.go"): dest,
	}
	blob, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/store/", "-count=1",
		"-run", "^"+getLegName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	out := string(combined)

	if strings.Contains(out, "no tests to run") && runErr == nil {
		t.Fatalf("the overlay selected no test, so this control measured "+
			"nothing:\n%s", out)
	}
	// A build failure is not a control either: it would go red for a reason
	// unrelated to the defect.
	for _, broken := range []string{"[build failed]", "cannot find package",
		"syntax error", "undefined:"} {
		if strings.Contains(out, broken) {
			t.Fatalf("the control died of a build problem (%q), so it measured "+
				"nothing:\n%s", broken, out)
		}
	}
	if runErr == nil {
		t.Fatalf("the HTTP guard PASSED on the pinned pre-fix tree, so it does "+
			"not bound the defect it names:\n%s", out)
	}
	// And it must fail for THIS reason, not some other assertion in the arm.
	if !strings.Contains(out, "unverified bytes as mail") {
		t.Fatalf("the guard failed for the wrong reason on the pre-fix tree; "+
			"expected the served-unverified-bytes assertion to bite:\n%s", out)
	}
}
