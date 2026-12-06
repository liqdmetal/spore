package store

// Sub-second deadline precision for DiskStore (the mid-second reap gap the
// reap ticker surfaced): .expms carries the exact millisecond deadline and
// takes precedence over the seconds floor in .exp, so expired()/Reap and
// Get agree on mid-second boundaries and the reaper acts on the first pass
// after the true deadline.

import (
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

// msCid is the address OF THE BODY, never an arbitrary literal. Get now re-derives
// sha256(bytes) and refuses a body that does not hash to the cid it was asked
// for, so a synthetic address here would make every arm below fail on the guard
// instead of on the deadline it pins.
func msCid(body []byte) [32]byte {
	return crypto.CID(body)
}

func writeHolds(t *testing.T, s *DiskStore, cid [32]byte, body []byte, sec, ms int64) {
	t.Helper()
	if err := os.WriteFile(s.expPath(cid), []byte(strconv.FormatInt(sec, 10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if ms != 0 {
		if err := os.WriteFile(s.expPathMS(cid), []byte(strconv.FormatInt(ms, 10)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(s.bodyPath(cid), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

// mintDeadline returns a wall-clock deadline ~300ms past a second boundary:
// the caller's pre-deadline phase gets >=1.3s of margin and the deadline
// itself keeps >=700ms of sub-second room before the next boundary. Fixed
// now+300ms deadlines (the original shape) race CI clock corrections: a
// forward wall step consumes the whole margin and the first classification
// sees the hold as already expired ("reaped before the deadline", seen on
// Windows -race). Anchoring at the boundary pads both phases; a residual
// backward step is unobservable to wall-only tests and fails with an
// explicit signature instead of a mysterious number. (Mirror of the helper
// in internal/peerstore/reap_ticker_test.go — same mechanism, same anchor.)
func mintDeadline() time.Time {
	d := time.Now().Truncate(time.Second).Add(time.Second + 300*time.Millisecond)
	if time.Until(d) < 700*time.Millisecond {
		d = d.Add(time.Second)
	}
	return d
}

// mintFaraway anchors the "has NOT expired yet" half of a test: a mid-second
// deadline an hour out, which no amount of setup can consume.
//
// mintDeadline's 0.7-1.3s margin is fine on a quiet machine and was being
// eaten by descheduling under the pre-push -race gate, which runs this package
// beside two others: TestDiskStoreServedAndReapedAgreeOnMidSecondBoundary
// failed with "serving stopped before the ms deadline: store: expired" while
// the store was doing exactly what its contract says. The deadline that must
// be crossed is minted per-test AFTER the pre-deadline assertions, where a
// slow write only makes the crossing more certain.
func mintFaraway() time.Time {
	return time.Now().Add(time.Hour).Truncate(time.Second).Add(300 * time.Millisecond)
}

// spinPastDeadline advances to strictly after the wall-clock deadline using
// the same comparison the store's classification uses (After, not a
// Before-negation): exiting on equality would let one Get/Reap sample land
// exactly on the millisecond boundary and fail spuriously. The monotonic
// anchor bounds the spin even if the wall clock steps backward mid-test.
func spinPastDeadline(t *testing.T, deadline time.Time) {
	t.Helper()
	start := time.Now()
	for !time.Now().After(deadline) {
		if time.Since(start) > 2*time.Second {
			t.Fatal("wall clock did not reach the deadline within 2s (stepped backward?)")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestDiskStoreSubSecondExpiryEnforcedAtRead: with a .expms deadline 300ms in
// the future, Get must refuse (ErrExpired) once the deadline passes WITHOUT
// the seconds-floor boundary being crossed — the exact case the old
// seconds-only logic got wrong (it would serve for up to another second).
func TestDiskStoreSubSecondExpiryEnforcedAtRead(t *testing.T) {
	s, _ := NewDiskStore(t.TempDir())
	body := []byte("mid-second body")
	cid := msCid(body)

	// Still servable: anchored far out so setup cannot eat the margin.
	far := mintFaraway()
	writeHolds(t, s, cid, body, far.Unix(), far.UnixMilli())
	if _, err := s.Get(cid); err != nil {
		t.Fatalf("before deadline, get = %v, want the body", err)
	}

	// Then cross a mid-second deadline.
	deadline := mintDeadline()
	writeHolds(t, s, cid, body, deadline.Unix(), deadline.UnixMilli())
	spinPastDeadline(t, deadline) // crosses .expms; NOT the next second boundary
	if _, err := s.Get(cid); err != ErrExpired {
		t.Fatalf("after ms deadline, get err = %v, want ErrExpired", err)
	}
}

// TestDiskStoreSubSecondReapPromptness: Reap must remove the body on the
// first pass after the .expms deadline — mid-second — not on the second
// rollover.
func TestDiskStoreSubSecondReapPromptness(t *testing.T) {
	s, _ := NewDiskStore(t.TempDir())
	body := []byte("reap me mid-second")
	cid := msCid(body)

	// Not reapable yet: anchored far out so setup cannot eat the margin.
	far := mintFaraway()
	writeHolds(t, s, cid, body, far.Unix(), far.UnixMilli())
	if n := s.Reap(time.Now()); n != 0 {
		t.Fatalf("reaped %d before the deadline, want 0", n)
	}

	// Then cross a mid-second deadline.
	deadline := mintDeadline()
	writeHolds(t, s, cid, body, deadline.Unix(), deadline.UnixMilli())
	spinPastDeadline(t, deadline)
	if n := s.Reap(time.Now()); n != 1 {
		t.Fatalf("reaped %d after the ms deadline, want 1", n)
	}
	if _, err := s.Get(cid); err != ErrNotFound {
		t.Fatalf("post-reap get err = %v, want ErrNotFound", err)
	}
}

// TestDiskStoreSecondsOnlyHoldStillWorks: a hold written by an OLD binary
// (seconds .exp, no .expms) must keep working: enforced at read, reaped
// after the floor, .expms absent.
func TestDiskStoreSecondsOnlyHoldStillWorks(t *testing.T) {
	s, _ := NewDiskStore(t.TempDir())
	old := []byte("old-format body")
	cid := msCid(old)
	past := time.Now().Add(-time.Minute)
	writeHolds(t, s, cid, old, past.Unix(), 0) // no .expms

	if _, err := s.Get(cid); err != ErrExpired {
		t.Fatalf("seconds-only expired get err = %v, want ErrExpired", err)
	}
	if n := s.Reap(time.Now()); n != 1 {
		t.Fatalf("seconds-only reap = %d, want 1", n)
	}
}

// TestDiskStoreDowngradeNeverMisreadsMsHold: a hold with BOTH records read
// by code that only understands .exp (simulated by checking the seconds
// floor directly) must see the floor — which is <= the true ms deadline, so
// a downgrade errs toward COMPOSTING EARLY, never serving longer.
func TestDiskStoreDowngradeNeverMisreadsMsHold(t *testing.T) {
	s, _ := NewDiskStore(t.TempDir())
	future := []byte("future body")
	cid := msCid(future)
	deadline := time.Now().Add(time.Hour)
	writeHolds(t, s, cid, future, deadline.Unix(), deadline.UnixMilli())

	// The downgrade contract: the floor in .exp is parseable and in the
	// future (this binary would keep serving), and the ms record is >= the
	// floor (never less — Put derives both from one deadline).
	floorRaw, err := os.ReadFile(s.expPath(cid))
	if err != nil {
		t.Fatal(err)
	}
	floor, perr := strconv.ParseInt(string(floorRaw), 10, 64)
	if perr != nil || floor < time.Now().Unix() {
		t.Fatalf("floor not parseable/future: %q %v", floorRaw, perr)
	}
	msRaw, err := os.ReadFile(s.expPathMS(cid))
	if err != nil {
		t.Fatal(err)
	}
	ms, perr := strconv.ParseInt(string(msRaw), 10, 64)
	if perr != nil || ms < floor*1000 {
		t.Fatalf("ms record below the seconds floor: %d < %d*1000", ms, floor)
	}
}

// TestDiskStorePutWritesMsRecordAndZeroDeadlineSkipsIt: Put via the real
// path writes .expms for real deadlines and omits it for zero (never
// expires); Delete removes both records.
func TestDiskStorePutWritesMsRecordAndZeroDeadlineSkipsIt(t *testing.T) {
	s, _ := NewDiskStore(t.TempDir())
	live := crypto.CID([]byte("x"))
	if err := s.Put(live, []byte("x"), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.expPathMS(live)); err != nil {
		t.Fatalf("real deadline must write .expms: %v", err)
	}
	never := crypto.CID([]byte("y"))
	if err := s.Put(never, []byte("y"), time.Time{}); err != nil {
		t.Fatal(err)
	}
	// Zero deadline keeps the original .exp convention: the file exists with
	// "0" (never expires) so the crash-ordering record is always present.
	zeroRaw, err := os.ReadFile(s.expPath(never))
	if err != nil || string(zeroRaw) != "0" {
		t.Fatalf("zero deadline .exp = %q, %v; want \"0\"", zeroRaw, err)
	}
	if _, err := os.Stat(s.expPathMS(never)); !os.IsNotExist(err) {
		t.Fatalf("zero deadline must not write .expms, stat err=%v", err)
	}
	if err := s.Delete(live); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.expPathMS(live)); !os.IsNotExist(err) {
		t.Fatalf("delete left the .expms behind: %v", err)
	}
}

// TestDiskStoreServedAndReapedAgreeOnMidSecondBoundary: Get and Reap must
// never disagree — right up to the ms deadline the body is servable and NOT
// reapable; after it, it is refused and reapable on the same pass.
func TestDiskStoreServedAndReapedAgreeOnMidSecondBoundary(t *testing.T) {
	s, _ := NewDiskStore(t.TempDir())
	body := []byte("boundary body")
	cid := msCid(body)

	// The pre-deadline half is anchored far out: whether the body is still
	// servable must not depend on how long the setup took. Reap judges the
	// instant it is handed, so it is handed one that is provably before the
	// deadline as well.
	far := mintFaraway()
	writeHolds(t, s, cid, body, far.Unix(), far.UnixMilli())
	if n := s.Reap(far.Add(-time.Millisecond)); n != 0 {
		t.Fatalf("reap fired before the deadline: %d", n)
	}
	if _, err := s.Get(cid); err != nil {
		t.Fatalf("serving stopped before the ms deadline: %v", err)
	}

	// The half that crosses the boundary re-arms with a near mid-second
	// deadline; a slow write only makes the crossing more certain.
	deadline := mintDeadline()
	writeHolds(t, s, cid, body, deadline.Unix(), deadline.UnixMilli())
	spinPastDeadline(t, deadline)
	if _, err := s.Get(cid); err != ErrExpired {
		t.Fatalf("serving continued past the ms deadline: %v", err)
	}
	if n := s.Reap(time.Now().Add(time.Millisecond)); n != 1 {
		t.Fatalf("reap did not fire after the ms deadline: %d", n)
	}
}
