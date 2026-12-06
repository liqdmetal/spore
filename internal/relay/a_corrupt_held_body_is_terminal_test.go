// A relay held a CORRUPT body and retried it until its burn deadline.
//
// THE DEFECT
// ----------
// `Relay.forwardOne` read the held body and decided "retry vs drop" with two
// EQUALITY comparisons:
//
//	body, err := r.st.Get(cid)
//	if err != nil {
//		return err == store.ErrNotFound || err == store.ErrExpired
//	}
//
// `DiskStore.Get` refuses a mismatched body and WRAPS the refusal with %w:
//
//	diskstore: body <cid>: store: served body does not hash to the requested
//	cid (want <a>, got <b>)
//
// That error is == to neither sentinel, so forwardOne returned false, and the
// caller reads false as "schedule another attempt".
//
// MEASURED 2026-12-06 on DESKTOP-V52NF2O through the real `ForwardOnce` over the
// shipped `DiskStore` -- the store `relay run -dir` constructs -- with one held
// body whose file was corrupted on disk in place:
//
//	DiskStore.Get -> diskstore: body a348cbd8...: store: served body does not
//	                 hash to the requested cid (want a348cbd8902c9477, got
//	                 925ca8430a2da153)
//	              == ErrNotFound? false    == ErrExpired? false
//	ForwardOnce   -> forwarded=0 dropped=0 stillPending=true attempts=1
//
// So the body sat pending and `backoff` kept scheduling retries until the
// deadline, while the relay held bytes it would never deliver.
//
// THE RULE THE CODE ALREADY STATES IS THE RIGHT ONE. Twenty lines below that
// equality test the egress check says exactly what should happen -- "Treated as
// a terminal drop rather than a retry: no number of retries makes a mismatched
// body match" -- and `TestForwardRefusesToPropagateAMismatchedBody` pins that
// the body is not SENT. Neither caught this, because the STORE refused before
// the egress check was ever reached: the guard exists and the corrupt body never
// arrives to be graded by it.
//
// THE PULL LEG IS ALIGNMENT, NOT A DEFECT, AND MY FIRST DRAFT GOT THIS WRONG.
// `handlePull` also dispatched on `switch err`, so changing it to `errors.Is`
// looked like the same bug a second time. It is not: no shipped store wraps
// `ErrNotFound` or `ErrExpired` -- `DiskStore.Get` returns the bare sentinel on
// a miss -- so the pre-fix pull leg ALREADY answered 404 correctly. The arm
// below is what caught the overclaim: it ran the missing-body guard against the
// pinned blob and the guard PASSED there.
//
//	DiskStore.Get(miss)        -> `store: not found`, == ErrNotFound TRUE
//	GET /relay/<cid> pre-fix   -> HTTP 404
//
// So the missing-body and expired-body arms below are KEPT arms: they pin
// behaviour that is correct on both trees, so a later edit cannot break it. The
// equality form was right by luck rather than by contract (nothing forbids a
// store adding context with %w, and `DiskStore.Get` does exactly that for
// `ErrBodyMismatch` one branch away), and the other three consumers in this
// tree -- peerstore, mailbox, relaystore -- already use `errors.Is`.
//
// WHAT IS CLAIMED, AND WHAT IS NOT
// --------------------------------
// ONE measured defect: a corrupt held body was retried to its burn deadline.
// That is fixed here and controlled by value. The pull-leg change claims no
// defect; it is alignment with the rest of the tree.
//
// NOT CLAIMED, measured so it is not mistaken for covered: `ForwardOnce` counts
// a TERMINAL DROP in its `forwarded` return, so a corrupt body that is correctly
// dropped still increments `forwarded`. That conflation is PRE-EXISTING -- blob
// 7497cca0 already returns `true // dropped, not retried` from the egress branch
// and already increments `forwarded` on it -- and this change widens the
// population that reaches it by one. It is a counting defect on an
// operator-visible total, not a delivery defect, and it is left for its own
// change rather than folded in here.
//
// THE BY-VALUE CONTROL runs the corrupt-body guard against the pinned pre-fix
// blob through `go test -overlay`, where it must FAIL with the still-pending
// assertion biting. A second control requires the MISSING-body guard to PASS on
// that same blob, which is what keeps the pull-leg claim honest: if a later edit
// makes that arm bite on the pre-fix tree, the pull leg really was a defect and
// this header is wrong.

package relay

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/store"
)

// preFixRelaySHA is internal/relay/relay.go BEFORE this change, a literal BLOB
// id. Never a revision expression: `HEAD~1:path` drifts with every later commit
// and the control must measure the same bytes forever.
const preFixRelaySHA = "7497cca0cb3aa3ac4f2a8b2d323278838b1b2a48"

const (
	// corruptGuardName must FAIL on the pinned pre-fix blob.
	corruptGuardName = "TestACorruptHeldBodyIsDroppedNotRetried"
	// missingGuardName must PASS on BOTH trees: it pins alignment, not a fix.
	missingGuardName = "TestAPullOfAMissingBodyIs404Not500"
)

// corruptOnDisk builds the DiskStore shape this defect is about: a body written
// under its CID, then the file's bytes replaced so it no longer hashes to the
// address it is stored at. `relay run -dir` is exactly this store.
func corruptOnDisk(t *testing.T) (*store.DiskStore, [32]byte, []byte) {
	t.Helper()
	dir := t.TempDir()
	ds, err := store.NewDiskStore(dir)
	if err != nil {
		t.Fatalf("NewDiskStore: %v", err)
	}
	body := []byte("ciphertext-that-will-rot")
	cid := sha256.Sum256(body)
	if err := ds.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("seed: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read store dir: %v", err)
	}
	corrupted := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()),
			[]byte("CORRUPTED BYTES ENTIRELY DIFFERENT"), 0o600); err != nil {
			t.Fatalf("corrupt %s: %v", e.Name(), err)
		}
		corrupted++
	}
	// PREMISE, asserted before the arm can pass for the wrong reason: if nothing
	// was corrupted then this fixture models the happy path and measures nothing.
	if corrupted == 0 {
		t.Fatal("no files in the store dir, so nothing was corrupted and this " +
			"arm would never reach the defect")
	}
	return ds, cid, body
}

// holdPending puts a body into the relay's forwarding index the way a push does,
// so ForwardOnce will attempt it on the next pass.
func holdPending(r *Relay, cid [32]byte, n int) {
	r.mu.Lock()
	r.pending[cid] = &pending{
		dest:     "http://127.0.0.1:1",
		deadline: time.Now().Add(time.Hour),
		bodyLen:  int64(n),
		nextTry:  time.Now(),
	}
	r.mu.Unlock()
}

// ----------------------------------------------------------------------- guards

func TestACorruptHeldBodyIsDroppedNotRetried(t *testing.T) {
	ds, cid, body := corruptOnDisk(t)

	// PREMISE asserted first: the store really does refuse these bytes, and
	// refuses them with ErrBodyMismatch. On a tree whose Get returned the
	// corrupted body this whole arm would measure the happy path.
	if _, gerr := ds.Get(cid); gerr == nil {
		t.Fatal("the store served the corrupted body, so this fixture does not " +
			"model corruption at all")
	} else if !errors.Is(gerr, store.ErrBodyMismatch) {
		t.Fatalf("the store refused with %v, which is not ErrBodyMismatch; this "+
			"arm is about that sentinel", gerr)
	}

	r := New(ds)
	r.SetAllowedDests([]string{"http://127.0.0.1:1"})
	holdPending(r, cid, len(body))

	r.ForwardOnce(context.Background())

	r.mu.Lock()
	p, still := r.pending[cid]
	attempts := 0
	if still {
		attempts = p.attempts
	}
	r.mu.Unlock()

	if still {
		t.Fatalf("a CORRUPT body is still pending after a forward pass "+
			"(attempts=%d), so the relay retries it until the burn deadline "+
			"while the code comment promises a terminal drop", attempts)
	}
}

func TestAMissingHeldBodyIsAlsoDropped(t *testing.T) {
	// KEPT. A body that is simply GONE was already terminal under the pre-fix
	// equality test, and must stay terminal.
	ds, err := store.NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewDiskStore: %v", err)
	}
	cid := sha256.Sum256([]byte("never stored"))
	r := New(ds)
	r.SetAllowedDests([]string{"http://127.0.0.1:1"})
	holdPending(r, cid, 11)

	r.ForwardOnce(context.Background())

	r.mu.Lock()
	_, still := r.pending[cid]
	r.mu.Unlock()
	if still {
		t.Fatal("a missing body was left pending; absence is terminal for the " +
			"forward leg")
	}
}

func TestAPullOfAMissingBodyIs404Not500(t *testing.T) {
	// KEPT, and deliberately so: this behaviour is already correct on the
	// pre-fix tree (no shipped store wraps ErrNotFound), so it pins alignment
	// rather than a fix. `TestThePullArmPassesOnBothTrees` enforces that reading.
	ds, err := store.NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewDiskStore: %v", err)
	}
	r := New(ds)
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()

	missing := sha256.Sum256([]byte("never stored"))
	res, err := http.Get(srv.URL + "/relay/" + hexOf(missing))
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("a MISSING body returned HTTP %d, want 404; a client is told "+
			"the relay is broken when the body is simply absent", res.StatusCode)
	}
}

func TestAPullOfAnExpiredBodyStillAsksTheClientToStop(t *testing.T) {
	// KEPT. Expiry has its own meaning ("gone, stop asking") and the pre-fix
	// switch already mapped it to 404. It must not become a 500.
	ds, err := store.NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewDiskStore: %v", err)
	}
	body := []byte("expiring-body")
	cid := sha256.Sum256(body)
	if err := ds.Put(cid, body, time.Now().Add(-time.Minute)); err != nil {
		t.Fatalf("seed expired body: %v", err)
	}
	r := New(ds)
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()
	res, err := http.Get(srv.URL + "/relay/" + hexOf(cid))
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("an EXPIRED body returned HTTP %d, want 404", res.StatusCode)
	}
}

// ---------------------------------------------------------------- control, by value

// overlayRun applies the pinned pre-fix relay.go through `go test -overlay` and
// runs ONE named arm against it. Returns the combined output and whether it
// passed.
//
// It does NOT reuse the cmd/spore package's shared `overlayRun`: that helper
// hardcodes its own -run regex and its own root, so calling it here would select
// a different test, go would report "no tests to run", and this control would
// read as a pass over an assertion that never executed.
func overlayRun(t *testing.T, sha string, guard string) (string, bool) {
	t.Helper()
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

	out, err := exec.Command("git", "-C", root, "cat-file", "blob", sha).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", sha[:12], err)
	}
	if len(out) == 0 {
		t.Fatalf("git returned no bytes for blob %s", sha[:12])
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "relay_pre.go")
	if err := os.WriteFile(replacement, out, 0o600); err != nil {
		t.Fatalf("write pinned relay.go: %v", err)
	}
	replace := map[string]string{
		filepath.Join(root, "internal", "relay", "relay.go"): replacement,
	}
	blob, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/relay/", "-count=1",
		"-run", "^"+guard+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	return string(combined), runErr == nil
}

// assertNoBuildFailure distinguishes a behavioural red from a control that
// measured nothing at all: a build error, or a -run that selected no test,
// would go red while proving nothing about the defect.
func assertNoBuildFailure(t *testing.T, out, guard string) {
	t.Helper()
	if strings.Contains(out, "no tests to run") {
		t.Fatalf("the overlay selected no test (%s), so this control measured "+
			"nothing:\n%s", guard, out)
	}
	for _, broken := range []string{"[build failed]", "cannot find package",
		"syntax error", "undefined:"} {
		if strings.Contains(out, broken) {
			t.Fatalf("the control died of a build problem (%q), so it measured "+
				"nothing:\n%s", broken, out)
		}
	}
}

func TestControlTheCorruptBodyWasRetriedOnThePinnedPreFixTree(t *testing.T) {
	// CONTROL. The guard above must be load-bearing. Against the pre-fix blob the
	// corrupt body stays PENDING and the arm goes red for the right reason.
	out, passed := overlayRun(t, preFixRelaySHA, corruptGuardName)
	assertNoBuildFailure(t, out, corruptGuardName)
	if passed {
		t.Fatalf("%s PASSED on the pinned pre-fix tree, so it does not bound the "+
			"defect it names:\n%s", corruptGuardName, out)
	}
	if !strings.Contains(out, "still pending") {
		t.Fatalf("the corrupt-body guard failed for the wrong reason on the "+
			"pre-fix tree; expected the still-pending assertion to bite:\n%s", out)
	}
}

func TestThePullArmPassesOnBothTreesSoItClaimsNoDefect(t *testing.T) {
	// THIS ARM EXISTS BECAUSE THE OPPOSITE WAS ONCE WRITTEN HERE. A first draft
	// shipped a control asserting the pre-fix pull leg answered 500 for a missing
	// body. Running it showed the arm PASSED on the pinned blob -- no shipped
	// store wraps ErrNotFound, so 404 was already correct. The control caught the
	// overclaim, and this arm records the measurement so the claim cannot creep
	// back: the pull leg must pass on BOTH trees, which is what makes it
	// alignment rather than a fix.
	out, passed := overlayRun(t, preFixRelaySHA, missingGuardName)
	assertNoBuildFailure(t, out, missingGuardName)
	if !passed {
		t.Fatalf("the missing-body 404 arm FAILED on the pre-fix tree, which "+
			"would mean absence IS wrapped and the pull leg was a real defect "+
			"after all -- re-measure before claiming either way:\n%s", out)
	}
}

func TestControlOnTheControlThePinnedTreeIsTheSameFile(t *testing.T) {
	// A broken blob read, or a blob from another era, would report success for
	// the controls above without measuring anything.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	raw, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixRelaySHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned blob %s: %v", preFixRelaySHA[:12], err)
	}
	source := string(raw)

	if !strings.Contains(source, "func (r *Relay) forwardOne(") {
		t.Fatalf("the pinned blob has no forwardOne, so it is not this file "+
			"(blob %s)", preFixRelaySHA[:12])
	}
	if !strings.Contains(source, "func (r *Relay) handlePull(") {
		t.Fatalf("the pinned blob has no handlePull")
	}
	// It must NOT already carry the fix...
	if strings.Contains(source, "errors.Is(err, store.ErrBodyMismatch)") {
		t.Fatalf("the pinned blob %s already checks ErrBodyMismatch, so it is "+
			"not the pre-fix tree", preFixRelaySHA[:12])
	}
	// ... and it must carry the exact equality test the control is about.
	if !strings.Contains(source,
		"return err == store.ErrNotFound || err == store.ErrExpired") {
		t.Fatalf("the pinned blob does not carry the equality test this change "+
			"replaces (blob %s)", preFixRelaySHA[:12])
	}
}
