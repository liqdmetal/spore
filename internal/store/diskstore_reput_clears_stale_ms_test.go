package store

// A RE-PUT WITH NO DEADLINE KEPT THE PREVIOUS BURN ALIVE.
//
// THE DEFECT, MEASURED 2026-12-19 on DESKTOP-V52NF2O
// --------------------------------------------------
// `deadlineFor` reads `.expms` FIRST and returns on it, so the millisecond
// refinement is consulted in preference to the seconds floor. `Put` only ever
// WROTE `.expms` -- when a non-zero deadline was asked for -- and never REMOVED
// one. Re-Putting the same ciphertext therefore left the old refinement live and
// made the new decision unreachable, because `.exp` was being rewritten while
// `.expms` still overrode it.
//
// Measured through the real httptest mailbox on a fresh dir, two Puts of one cid:
//
//   deadline 1st  deadline 2nd  .exp after  .expms after     GET /body
//   "-1"          absent        "0"         "-1000"         410 EXPIRED
//   "4102444800"  absent        "0"         "4102444800000" 200 (till 2100)
//
// Row one is the failure that matters. A peer re-pushing a body it had just been
// asked to hold WITHOUT LIMIT got 200 from /put and then 410 from /body: the
// mailbox acknowledged storing something and immediately refused to serve it.
// Row two is the mirror, and it is worse in the other direction -- a sender
// withdrawing a deadline silently kept one until 2100.
//
// `PutBody`'s documented contract is that a zero deadline never burns. A record
// that says "0" beside a millisecond file that says "-1000" does not implement
// that contract; it implements "never burns unless this body was ever given a
// deadline before".
//
// THE FIX. `Put` removes `.expms` when the deadline is zero, BEFORE the seconds
// floor is rewritten. Ordering is deliberate: a crash between the two writes
// leaves an absent refinement and the OLD `.exp`, which resolves to a stated
// deadline rather than to a stale millisecond one. Both are wrong-ish; the
// conservative one is the one that still reaps.
//
// THE CONTROL overlays ONLY `diskstore.go` with its pinned pre-fix blob. The fix
// adds no symbol, so the overlay builds -- unlike the `ErrDeadlineUnrepresentable`
// pin next door, where overlaying `store.go` made the test package fail to build
// and the control measured nothing.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

// : A literal BLOB id read with `git cat-file blob`. Never `HEAD~1`, never
// : `HEAD`: the subject is this file at the commit before THIS fix.
const preFixDiskstoreRePutSHA = "5a6e084d0e12c831a91c5650d44236afda15541d"

// : The guard this control re-runs by name, in its own subprocess.
const rePutGuardName = "TestARePutWithNoDeadlineClearsTheStaleMillisecondRecord"

// rePutCid is the address OF THE BODY it is given, never an arbitrary literal.
// DiskStore.Get now re-derives sha256(bytes) and refuses a body that does not
// hash to the cid it was asked for, so a synthetic address would make every arm
// below fail on the integrity guard instead of on the deadline it pins.
func rePutCid(body []byte) [32]byte {
	return crypto.CID(body)
}

func newRePutStore(t *testing.T) (*DiskStore, string) {
	t.Helper()
	dir := t.TempDir()
	ds, err := NewDiskStore(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	return ds, dir
}

func msRecord(t *testing.T, ds *DiskStore, cid [32]byte) (string, bool) {
	t.Helper()
	raw, err := os.ReadFile(ds.expPathMS(cid))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(raw)), true
}

// --------------------------------------------------------------- the guards --

// TestARePutWithNoDeadlineClearsTheStaleMillisecondRecord is the guard the
// control re-runs. It states the defect in the one sentence an operator needs:
// after a re-Put with no deadline, the body must behave as never-burning.
func TestARePutWithNoDeadlineClearsTheStaleMillisecondRecord(t *testing.T) {
	ds, _ := newRePutStore(t)
	body := []byte("ciphertext-held-until-withdrawn")
	cid := rePutCid(body)

	// First the body is given a deadline that has already passed.
	if err := ds.Put(cid, body, time.Now().Add(-time.Minute)); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	if _, ok := msRecord(t, ds, cid); !ok {
		t.Fatalf("the first Put wrote no .expms, so this arm cannot reach the " +
			"stale-refinement state at all")
	}
	if _, err := ds.Get(cid); err != ErrExpired {
		t.Fatalf("the first Put's past deadline did not expire the body: %v", err)
	}

	// Then the same body is re-Pushed with NO deadline: "hold it without limit".
	if err := ds.Put(cid, body, time.Time{}); err != nil {
		t.Fatalf("re-Put with no deadline: %v", err)
	}

	if ms, ok := msRecord(t, ds, cid); ok {
		t.Fatalf("a re-Put with NO deadline left the previous burn record in "+
			"place (.expms=%q); deadlineFor reads that file first, so the "+
			"withdrawn deadline is still in force", ms)
	}
	got, err := ds.Get(cid)
	if err != nil {
		t.Fatalf("after a re-Put asking for NO deadline the body is still %v; "+
			"the mailbox answered 200 to a request it then refused to serve", err)
	}
	if string(got) != string(body) {
		t.Fatalf("served body is not the one stored: %q", string(got))
	}
	if d, ok := ds.deadlineFor(cid); ok {
		t.Fatalf("deadlineFor still reports a deadline (%v) after the sender "+
			"withdrew it", d)
	}
}

// TestARePutNeverResurrectsTheDeadlineItReplaced covers the other direction: a
// stale refinement that lies in the FUTURE would have silently kept a deadline
// the sender withdrew, which no read can detect because the body is served.
func TestARePutNeverResurrectsTheDeadlineItReplaced(t *testing.T) {
	ds, _ := newRePutStore(t)
	body := []byte("ciphertext-with-future-burn")
	cid := rePutCid(body)

	future := time.Now().Add(72 * time.Hour)
	if err := ds.Put(cid, body, future); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	if err := ds.Put(cid, body, time.Time{}); err != nil {
		t.Fatalf("re-Put with no deadline: %v", err)
	}
	if d, ok := ds.deadlineFor(cid); ok {
		t.Fatalf("a withdrawn deadline survived as %v, so the body will burn "+
			"at a time its holder no longer asked for", d)
	}
	if n := ds.Reap(time.Now().Add(365 * 24 * time.Hour)); n != 0 {
		t.Fatalf("Reap removed %d body(ies) that were re-Put asking for NO "+
			"deadline", n)
	}
}

// ---------------------------------------------------------- opposite arms ----

// TestARealDeadlineStillWritesItsOwnMillisecondRecord is the arm that stops the
// fix from passing by never writing .expms at all.
func TestARealDeadlineStillWritesItsOwnMillisecondRecord(t *testing.T) {
	ds, _ := newRePutStore(t)
	ct := []byte("ct")
	cid := rePutCid(ct)
	dl := mintDeadline()
	if err := ds.Put(cid, ct, dl); err != nil {
		t.Fatalf("Put: %v", err)
	}
	ms, ok := msRecord(t, ds, cid)
	if !ok {
		t.Fatalf("a real deadline wrote no .expms, so mid-second precision is gone")
	}
	if ms == "0" {
		t.Fatalf(".expms holds the never-expires sentinel for a live deadline")
	}
	if d, ok := ds.deadlineFor(cid); !ok || !d.Equal(dl) {
		t.Fatalf("deadlineFor = (%v, %v), want (%v, true)", d, ok, dl)
	}
}

// TestARePutWithADifferentDeadlineReplacesTheRecord is the stale-VALUE arm: the
// presence of a record must not be mistaken for the record being current.
func TestARePutWithADifferentDeadlineReplacesTheRecord(t *testing.T) {
	ds, _ := newRePutStore(t)
	ct := []byte("ct")
	cid := rePutCid(ct)
	first := time.Now().Add(time.Hour).Truncate(time.Second)
	second := first.Add(48 * time.Hour)
	if err := ds.Put(cid, ct, first); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	if err := ds.Put(cid, ct, second); err != nil {
		t.Fatalf("second Put: %v", err)
	}
	d, ok := ds.deadlineFor(cid)
	if !ok {
		t.Fatalf("no deadline after a Put that stated one")
	}
	if !d.Equal(second) {
		t.Fatalf("deadlineFor = %v, want %v: a re-Put kept the earlier "+
			"millisecond record", d, second)
	}
}

// TestAZeroDeadlineOnAFreshBodyIsSilent pins that removing an absent refinement
// is not an error. A first-ever Put with no deadline is the common case on the
// no-burn path, and it must not start failing.
func TestAZeroDeadlineOnAFreshBodyIsSilent(t *testing.T) {
	ds, _ := newRePutStore(t)
	ct := []byte("ct-never-burns")
	cid := rePutCid(ct)
	if err := ds.Put(cid, ct, time.Time{}); err != nil {
		t.Fatalf("a first Put with no deadline failed: %v", err)
	}
	if _, err := ds.Get(cid); err != nil {
		t.Fatalf("a never-burning body must be servable: %v", err)
	}
	if _, ok := msRecord(t, ds, cid); ok {
		t.Fatalf("a never-burning body carries a millisecond record")
	}
}

// TestServedAndReapedAgreeAfterAWithdrawnDeadline keeps the two readers of the
// deadline in agreement, which is the property the store exists to keep.
func TestServedAndReapedAgreeAfterAWithdrawnDeadline(t *testing.T) {
	ds, _ := newRePutStore(t)
	body := []byte("ct-agreement")
	cid := rePutCid(body)
	if err := ds.Put(cid, body, time.Now().Add(-time.Hour)); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	if err := ds.Put(cid, body, time.Time{}); err != nil {
		t.Fatalf("re-Put: %v", err)
	}
	if _, err := ds.Get(cid); err != nil {
		t.Fatalf("Get after withdrawal: %v", err)
	}
	if n := ds.Reap(time.Now()); n != 0 {
		t.Fatalf("Reap reaped a body Get had just served: the two readers "+
			"disagree, removed %d", n)
	}
}

// -------------------------------------------------------- NEGATIVE CONTROL --

// TestThePreFixStoreKeptTheWithdrawnDeadline is the control. Only
// `diskstore.go` is overlaid, because this fix adds no symbol the test package
// names -- overlaying `store.go` there would be a build error, not a control.
func TestThePreFixStoreKeptTheWithdrawnDeadline(t *testing.T) {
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
		preFixDiskstoreRePutSHA).Output()
	if catErr != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v",
			preFixDiskstoreRePutSHA, catErr)
	}
	source := string(out)
	// Pin the ARTIFACT, not the topic. The blob must BE the body before the fix:
	// it must still write the refinement unconditionally-on-nonzero, and must
	// not yet remove it on a zero deadline.
	if !strings.Contains(source, "msTmp, err := os.CreateTemp") {
		t.Fatalf("the pinned blob does not write a millisecond record at all, " +
			"so it is not the pre-fix body")
	}
	if strings.Contains(source, "os.Remove(s.expPathMS(cid))") {
		t.Fatalf("the pinned blob already removes the refinement, so this "+
			"control would measure nothing (blob %s)", preFixDiskstoreRePutSHA)
	}

	work := t.TempDir()
	dest := filepath.Join(work, "diskstore.go")
	if err := os.WriteFile(dest, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix diskstore.go: %v", err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{
		"Replace": {
			filepath.Join(root, "internal", "store", "diskstore.go"): dest,
		},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/store/",
		"-run", "^"+rePutGuardName+"$", "-count=1", "-overlay", overlayPath)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the pre-fix store PASSED the guard, so the guard does not "+
			"measure the defect:\n%s", text)
	}
	// A build failure would also be a non-zero exit, and would mean the
	// subprocess measured nothing. Require evidence that the guard itself ran
	// and failed on its own assertion.
	if strings.Contains(text, "[build failed]") ||
		strings.Contains(text, "undefined:") {
		t.Fatalf("the control died of a build error instead of biting by "+
			"value, so it measured nothing:\n%s", text)
	}
	if !strings.Contains(text, "left the previous burn record") &&
		!strings.Contains(text, "still reports a deadline") {
		t.Fatalf("the pre-fix store failed, but not on this guard's own "+
			"assertion, so the cause is unproven:\n%s", text)
	}
}
