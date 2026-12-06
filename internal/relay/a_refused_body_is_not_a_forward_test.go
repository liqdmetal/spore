package relay

// A RELAY REPORTED A BODY FORWARDED AND SENT ZERO REQUESTS.
//
// `ForwardOnce` returns `(forwarded, dropped)` and an operator reads that pair as
// the delivery total. It was computed through `forwardOne`'s bool, which folded
// three different outcomes into one value:
//
//	delivered    the destination answered 2xx
//	dropped      terminal, and NOTHING WAS SENT -- the body was gone, failed its
//	             own egress hash check, or the destination was no longer allowed
//	retry        transient; the body stays held and a backoff is scheduled
//
// Every `true` incremented `forwarded`, so the two non-delivery terminal arms were
// counted as successful forwards.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O through the real ForwardOnce over the
// shipped store: one held body, and its destination allowlist tightened AFTER
// acceptance -- the exact case `forwardOne`'s own defence-in-depth comment names
// ("a body accepted under one policy can never be forwarded under a stricter
// one"):
//
//	ForwardOnce -> forwarded=1 dropped=0 held=0
//	destination received: NOTHING
//
// One body reported forwarded, zero HTTP requests issued. An operator reading the
// total cannot tell a working relay from one dropping every body at the door,
// which is this repo's standing defect class on the counter an operator trusts
// most.
//
// `a_corrupt_held_body_is_terminal_test.go` named this conflation and left it
// deliberately -- "a counting defect on an operator-visible total, not a delivery
// defect ... left for its own change". This file is that change.
//
// WHY `forwardOne` KEEPS ITS BOOL. A by-value control in this package overlays
// relay.go with the pre-fix blob, and `egress_cid_verification_test.go` names
// `forwardOne`. Changing its signature broke BOTH at compile time, and a control
// that dies of a build error has measured nothing. So `forwardOne` is now a
// wrapper preserving its exact meaning ("do not retry"), and `ForwardOnce` calls
// `forwardOneOutcome`, which keeps delivered and dropped apart.
//
// NEGATIVE CONTROL
// ----------------
// The control below runs the pinned pre-fix blob and requires it to report the
// refused body as FORWARDED on the same fixture. A guard that only greps for the
// new constant cannot see whether the counter branch is reachable.

import (
	"context"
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
	"github.com/liqdmetal/spore/internal/store"
)

// forwardCountPreFixBlob is HEAD:internal/relay/relay.go BEFORE this fix.
const forwardCountPreFixBlob = "9ff313e7c835c5b42d886fc9ef9595cad2dcf39d"

// refusedDestChain builds a relay holding ONE body whose destination allowlist is
// emptied after the push, so the forward pass must refuse it without sending.
//
// It returns the relay, its HTTP server, and the destination's request counter so
// an arm can assert the "nothing was sent" half rather than only the counter half.
func refusedDestChain(t *testing.T) (r *Relay, cid [32]byte, requests *int) {
	t.Helper()
	var hits int
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(dest.Close)

	r, rsrv := newRelay(t, "", dest.URL)
	body := "a body the forward pass must refuse without sending"
	cid = crypto.CID([]byte(body))
	if err := PushViaRelay(context.Background(), rsrv.URL, dest.URL, cid,
		[]byte(body), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("push: %v", err)
	}

	// Tighten the policy AFTER acceptance: forwardOne's own comment promises the
	// body can never be forwarded under a stricter one.
	r.mu.Lock()
	r.allowed = map[string]bool{}
	r.mu.Unlock()
	return r, cid, &hits
}

// TestARefusedBodyIsNotCountedAsForwarded is the guard.
func TestARefusedBodyIsNotCountedAsForwarded(t *testing.T) {
	r, cid, requests := refusedDestChain(t)

	forwarded, dropped := r.ForwardOnce(context.Background())

	if *requests != 0 {
		t.Fatalf("the relay issued %d request(s), so this fixture does not model a "+
			"refusal at all and the arm measures the happy path", *requests)
	}
	if forwarded != 0 {
		t.Fatalf("forwarded = %d for a body the relay NEVER SENT; the counter an "+
			"operator reads as a delivery total is counting refusals as forwards",
			forwarded)
	}
	if dropped != 1 {
		t.Fatalf("dropped = %d, want 1; a terminal refusal must land in the drop "+
			"counter, which is the whole point of separating the two", dropped)
	}
	if r.Len() != 0 {
		t.Fatalf("relay still holds %d body(ies), want 0; a terminal refusal is not "+
			"a retry", r.Len())
	}
	_ = cid
}

// The other terminal arm: a body whose bytes do not hash to its cid. Nothing is
// sent AND the body is not retried, so it must count as a drop, never a forward.
func TestAMismatchedEgressBodyIsNotCountedAsForwarded(t *testing.T) {
	good := []byte("the body this cid names")
	cid := crypto.CID(good)

	var hits int
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(dest.Close)

	// A store that hands back DIFFERENT bytes for the same cid.
	r := New(&mismatchedStore{liar: []byte("not the body this cid names")})
	r.SetAllowedDests([]string{dest.URL})
	r.mu.Lock()
	r.pending[cid] = &pending{
		dest: dest.URL, deadline: time.Now().Add(time.Hour),
		bodyLen: int64(len(good)), nextTry: time.Now(),
	}
	r.mu.Unlock()

	forwarded, dropped := r.ForwardOnce(context.Background())

	if hits != 0 {
		t.Fatalf("the relay sent %d request(s) carrying a body that does not hash to "+
			"its cid; the egress check is what stops it", hits)
	}
	if forwarded != 0 {
		t.Fatalf("forwarded = %d for a body that FAILED its own egress hash check",
			forwarded)
	}
	if dropped != 1 {
		t.Fatalf("dropped = %d, want 1; a mismatched body is terminal", dropped)
	}
}

// TestADeliveredBodyIsStillCountedAsForwarded is the control that keeps the arms
// above from passing for a relay that never counts anything.
func TestADeliveredBodyIsStillCountedAsForwarded(t *testing.T) {
	var got string
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		buf := make([]byte, 4096)
		n, _ := req.Body.Read(buf)
		got = string(buf[:n])
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(dest.Close)

	r, rsrv := newRelay(t, "", dest.URL)
	body := "a body that really is delivered"
	cid := crypto.CID([]byte(body))
	if err := PushViaRelay(context.Background(), rsrv.URL, dest.URL, cid,
		[]byte(body), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("push: %v", err)
	}

	forwarded, dropped := r.ForwardOnce(context.Background())

	if forwarded != 1 || dropped != 0 {
		t.Fatalf("ForwardOnce = (%d forwarded, %d dropped), want (1, 0)", forwarded, dropped)
	}
	if got != body {
		t.Fatalf("the destination received %q, want %q", got, body)
	}
}

// A transient failure is neither delivered nor dropped: the body must stay held.
func TestATransientFailureIsNeitherForwardedNorDropped(t *testing.T) {
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(dest.Close)

	r, rsrv := newRelay(t, "", dest.URL)
	body := "a body whose destination is failing"
	cid := crypto.CID([]byte(body))
	if err := PushViaRelay(context.Background(), rsrv.URL, dest.URL, cid,
		[]byte(body), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("push: %v", err)
	}

	forwarded, dropped := r.ForwardOnce(context.Background())

	if forwarded != 0 || dropped != 0 {
		t.Fatalf("ForwardOnce = (%d forwarded, %d dropped), want (0, 0); a 5xx is a "+
			"retry, not a delivery and not a terminal drop", forwarded, dropped)
	}
	if r.Len() != 1 {
		t.Fatalf("relay dropped a body whose destination was merely failing: Len=%d", r.Len())
	}
}

// The expired-deadline arm: dropped, and never forwarded. It was already correct
// before the fix and is kept so a change to the counter cannot silently move it.
func TestAnExpiredBodyIsDroppedAndNotForwarded(t *testing.T) {
	var hits int
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(dest.Close)

	// A REAL store, not nil: `ForwardOnce` reaches `drop` on this arm and drop
	// calls st.Delete, so a nil store panicked inside the fixture rather than
	// measuring the counter. The body is deliberately NOT stored -- the arm is
	// about the deadline branch, which runs before any store read.
	r := New(store.NewMemStore())
	r.SetAllowedDests([]string{dest.URL})
	body := []byte("expired before any forward")
	cid := crypto.CID(body)
	r.mu.Lock()
	r.pending[cid] = &pending{
		dest: dest.URL, deadline: time.Now().Add(-time.Minute),
		bodyLen: int64(len(body)),
	}
	r.mu.Unlock()

	forwarded, dropped := r.ForwardOnce(context.Background())

	if hits != 0 {
		t.Fatalf("an expired body was forwarded to the destination")
	}
	if forwarded != 0 || dropped != 1 {
		t.Fatalf("ForwardOnce = (%d forwarded, %d dropped), want (0, 1)", forwarded, dropped)
	}
}

// hexCID is local so this file does not depend on a helper another test file owns.
func hexCID(c [32]byte) string { return hex.EncodeToString(c[:]) }

// forwardCountGuardName is the arm the overlay control re-runs by name.
const forwardCountGuardName = "TestARefusedBodyIsNotCountedAsForwarded"

// forwardCountGuardMessage is the guard's own assertion text. The control
// requires this string in the pre-fix output, so a build or setup failure cannot
// be mistaken for the defect.
const forwardCountGuardMessage = "the counter an operator reads as a delivery total is counting refusals as forwards"

// TestThePreFixRelayCountsARefusalAsAForward is the NEGATIVE CONTROL.
//
// It overlays relay.go with the pinned pre-fix blob and requires the guard above
// to fail BY VALUE on the same fixture: pre-fix, a refused body incremented
// `forwarded` rather than `dropped`.
//
// WHY THE OVERLAY STILL COMPILES. This is the reason `forwardOne` kept its bool
// signature. A control that overlays a file whose arity changed dies at COMPILE
// time, and a control that dies of a build error has measured nothing -- my own
// first attempt at this fix changed the signature and broke two existing overlay
// controls in this package exactly that way. The pre-fix blob declares no
// `forwardOutcome`, and no file under test names it, so the package builds.
func TestThePreFixRelayCountsARefusalAsAForward(t *testing.T) {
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

	out, catErr := exec.Command("git", "-C", root, "cat-file", "blob",
		forwardCountPreFixBlob).Output()
	if catErr != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v",
			forwardCountPreFixBlob, catErr)
	}
	source := string(out)

	// Pin the ARTIFACT, not the topic.
	if !strings.Contains(source, "func (r *Relay) forwardOne(") {
		t.Fatalf("the pinned blob has no forwardOne, so it is not this file (blob %s)",
			forwardCountPreFixBlob)
	}
	if !strings.Contains(source, "return true // dropped, not retried") {
		t.Fatalf("the pinned blob does not carry the terminal-drop-returns-true shape, "+
			"so it is not the pre-fix body (blob %s)", forwardCountPreFixBlob)
	}
	if strings.Contains(source, "forwardDropped") || strings.Contains(source, "forwardOutcome") {
		t.Fatalf("the pinned blob already separates the outcomes, so this control would "+
			"measure nothing (blob %s)", forwardCountPreFixBlob)
	}

	work := t.TempDir()
	dest := filepath.Join(work, "relay.go")
	if err := os.WriteFile(dest, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix relay.go: %v", err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{
		"Replace": {
			filepath.Join(root, "internal", "relay", "relay.go"): dest,
		},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/relay/",
		"-run", "^"+forwardCountGuardName+"$", "-count=1", "-overlay", overlayPath)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the pinned pre-fix tree PASSED the guard, so the counter fix measures "+
			"nothing. blob=%s output=%s", forwardCountPreFixBlob, text)
	}
	if strings.Contains(text, "build failed") || strings.Contains(text, "cannot find") ||
		strings.Contains(text, "undefined:") {
		t.Fatalf("the pre-fix tree did not compile, so nothing was measured -- a control "+
			"that dies of a build error has measured nothing. output=%s", text)
	}
	if !strings.Contains(text, forwardCountGuardMessage) {
		t.Fatalf("the pre-fix tree failed, but not on the guard's assertion -- this control "+
			"measured a setup failure instead of the defect. want %q in output=%s",
			forwardCountGuardMessage, text)
	}
}
