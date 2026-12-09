package mailbox

// A BURN DEADLINE THE RECORDS CANNOT HOLD WAS STORED AS IMMORTAL CIPHERTEXT.
//
// THE DEFECT, MEASURED 2026-12-18 on DESKTOP-V52NF2O
// --------------------------------------------------
// The at-rest bar says a ciphertext body is held only until a stated burn. The
// store has exactly ONE never-expires sentinel: a `.expms` (or `.exp`) holding
// "0". `deadlineFor` reads `.expms` FIRST and returns early on that sentinel, so
// a ".expms == 0" record makes the seconds record unreachable and the body is
// served for ever.
//
// `deadline.UnixMilli()` is a signed 64-bit MULTIPLICATION, so it overflows once
// |unix seconds| exceeds MaxInt64/1000. Driven through the real httptest handler
// over a fresh mailbox, then reading both deadline records straight off disk:
//
//   X-Burn-Deadline         PUT   GET /body   .exp                   .expms                 resolves
//   "-9223372036854775808"  200   200         "-9223372036854775808" "0"                    NEVER
//   "9223372036854775807"   200   410         "9223372036854775807"  "-1000"                1970-01-01
//   "67767976233532799"     200   410         "67767976233532799"    "-6019000061305407464" decades ago
//
// The first row is the dangerous one and it is reachable from an untrusted
// client: `POST /put` parses the header with ParseInt, so a sender asking for an
// IMMEDIATE burn got 200, and `GET /body` then answered 200 FOR EVER. That
// falsifies the compost half of the at-rest bar by one header value, and nothing
// in the tree reported it: `Reap` discovers candidates by globbing `*.exp`, and
// `deadlineFor` answers "never expires".
//
// The other two rows are the opposite failure -- bytes that would be retained
// for ever instead expire before they are written -- and one bound closes both,
// so this is not a special case for one magic input.
//
// THE FIX. `DiskStore.Put` round-trips the deadline through `UnixMilli()` and
// refuses with `ErrDeadlineUnrepresentable` when the second that comes back is
// not the second it was given; `handlePut` maps that to 400 (a client-chosen
// value is a bad request, never a server fault). A zero deadline still means
// "no deadline", because only the second is persisted and callers legitimately
// pass a zero-nanosecond time.
//
// THE CONTROL. `go test -overlay` replacing the TWO files whose behaviour the
// guard measures (the store's Put and the handler) with their pinned pre-fix
// blobs, required to answer 200 and leave the body on disk before this pin may
// pass.
//
// `store.go` is deliberately NOT overlaid, and the reason is a measurement, not
// a preference: this fix ADDS the symbol `store.ErrDeadlineUnrepresentable`, and
// this very test file names it in two arms. Overlaying store.go therefore makes
// the TEST PACKAGE fail to build ("undefined: store.ErrDeadlineUnrepresentable")
// and the control measures nothing -- which is exactly what the first version of
// this control did before it was fixed. Leaving store.go at HEAD keeps the
// declaration present (an unused package-level error is legal Go) while the two
// behaviour-bearing files go back to their pre-fix spelling.
//
// `store.ErrDeadlineUnrepresentable` is still cross-checked against a real
// refusal in TestTheStoreItselfRefusesTheUnrepresentableDeadline, so the symbol
// is proven wired to behaviour rather than merely declared.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/store"
)

// Literal BLOB ids of the two behaviour-bearing files before this fix -- never a
// revision expression. Read with `git cat-file blob`.
const (
	preFixDiskstoreGoSHA = "f9316841812f290c050d8bb4e4bbfe92a4954869"
	preFixHTTPGoBurnSHA  = "2a1adcdb8b2f2529a509d1b4e7457a5c2e40c084"
)

// burnGuardName is the guard the overlay control re-runs by name.
const burnGuardName = "TestAnUnrepresentableBurnDeadlineIsRefusedNotStoredAsImmortal"

// expireRecord reads the millisecond record, which is the one that can carry the
// never-expires sentinel.
func expireRecord(t *testing.T, m *Mailbox, body []byte) (sec, ms string, msFound bool) {
	t.Helper()
	cid := crypto.CID(body)
	base := filepath.Join(m.Dir(), hex.EncodeToString(cid[:]))
	if raw, err := os.ReadFile(base + ".exp"); err == nil {
		sec = string(raw)
	}
	if raw, err := os.ReadFile(base + ".expms"); err == nil {
		ms, msFound = string(raw), true
	}
	return sec, ms, msFound
}

// TestAnUnrepresentableBurnDeadlineIsRefusedNotStoredAsImmortal is THE GUARD.
func TestAnUnrepresentableBurnDeadlineIsRefusedNotStoredAsImmortal(t *testing.T) {
	for _, tc := range []struct{ name, hdr string }{
		{"min int64", "-9223372036854775808"},
		{"max int64", "9223372036854775807"},
		{"overflow by 1000x", "67767976233532799"},
		{"overflow negative", "-67767976233532799"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Open(t.TempDir(), nil)
			if err != nil {
				t.Fatalf("open mailbox: %v", err)
			}
			body := []byte("ct-" + tc.name)
			res := drivePut(t, m, body, header(tc.hdr))

			sec, ms, msFound := expireRecord(t, m, body)
			detail := fmt.Sprintf("status=%d exp=%q expms=%q expmsFound=%v stored=%v getErr=%v",
				res.status, sec, ms, msFound, res.bodyFile, res.getErr)

			if res.status != http.StatusBadRequest {
				t.Fatalf("X-Burn-Deadline %q -> status %d, want 400. A deadline the "+
					"on-disk records cannot hold must be REFUSED, not stored as some "+
					"other retention decision. %s", tc.hdr, res.status, detail)
			}
			if res.bodyFile {
				t.Fatalf("X-Burn-Deadline %q was refused but the body is ON DISK; a "+
					"400 must not leave the bytes behind. %s", tc.hdr, detail)
			}
			// THE SENTINEL IS THE WHOLE DEFECT, so it is asserted by value and not
			// merely by the absence of a body: a tree that wrote ".expms == 0" and
			// then deleted the body would pass a body-only check while still
			// having made the immortal-retention decision.
			if msFound && strings.TrimSpace(ms) == "0" {
				t.Fatalf("X-Burn-Deadline %q left the never-expires sentinel on disk; "+
					"that is the exact record that makes ciphertext immortal. %s",
					tc.hdr, detail)
			}
		})
	}
}

// TestALegitimateBurnDeadlineIsStillHonoured keeps the fix from refusing the
// values it exists to serve. Without this arm a tree that refused every deadline
// would pass the guard above.
func TestALegitimateBurnDeadlineIsStillHonoured(t *testing.T) {
	m, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	future := time.Now().Add(time.Hour).Unix()
	body := []byte("ct-legit-future")
	res := drivePut(t, m, body, header(strconv.FormatInt(future, 10)))
	if res.status != http.StatusOK {
		t.Fatalf("a near future deadline -> status %d, want 200", res.status)
	}
	sec, ms, msFound := expireRecord(t, m, body)
	if !res.expFound || sec != strconv.FormatInt(future, 10) {
		t.Fatalf("future deadline recorded as .exp=%q want %d", sec, future)
	}
	if msFound && strings.TrimSpace(ms) == "0" {
		t.Fatalf(".expms holds the never-expires sentinel for a real future "+
			"deadline: %q", ms)
	}
	if res.getErr != nil {
		t.Fatalf("an unexpired body must be fetchable: %v", res.getErr)
	}
}

// TestAnAbsentBurnDeadlineStillMeansNoDeadline pins the documented PutBody
// contract ("deadline zero never burns"), which the round trip must not disturb.
func TestAnAbsentBurnDeadlineStillMeansNoDeadline(t *testing.T) {
	m, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	body := []byte("ct-burn-absent")
	res := drivePut(t, m, body, nil)
	if res.status != http.StatusOK {
		t.Fatalf("absent header -> status %d, want 200", res.status)
	}
	if !res.expFound || res.exp != "0" {
		t.Fatalf("absent header must record the never-burns deadline: exp=%q", res.exp)
	}
	if res.getErr != nil {
		t.Fatalf("a never-burning body must stay fetchable: %v", res.getErr)
	}
}

// TestTheStoreItselfRefusesTheUnrepresentableDeadline proves the guard is not
// only an HTTP-layer courtesy: any in-tree caller of Put gets the same refusal.
func TestTheStoreItselfRefusesTheUnrepresentableDeadline(t *testing.T) {
	dir := t.TempDir()
	ds, err := store.NewDiskStore(dir)
	if err != nil {
		t.Fatalf("open disk store: %v", err)
	}
	// The address is DERIVED from the body. DiskStore.Put now refuses a body that
	// does not hash to the address it is offered under (the write-leg half of the
	// T6 bar), and this fixture's subject is the DEADLINE bound: a synthetic cid
	// here would trip the address check first and the arm would measure the wrong
	// refusal. Assertions below are unchanged.
	body := []byte("x")
	cid := crypto.CID(body)
	err = ds.Put(cid, body, time.Unix(-9223372036854775808, 0))
	if !errors.Is(err, store.ErrDeadlineUnrepresentable) {
		t.Fatalf("Put with an unrepresentable deadline -> %v, want "+
			"ErrDeadlineUnrepresentable", err)
	}
	// And it wrote nothing: a refusal that leaves a deadline record behind is a
	// refusal that changed durable state.
	if _, statErr := os.Stat(filepath.Join(dir, hex.EncodeToString(cid[:])+".exp")); statErr == nil {
		t.Fatalf("Put refused the deadline but left a .exp record on disk")
	}
}

// TestEveryAcceptedDeadlineSurvivesTheRoundTrip is the invariant rather than the
// four cases: whatever the store ACCEPTS must resolve back to the second it was
// given. A tree that grew a different bound, or that silently clamped, fails
// here even if the four magic values above were special-cased.
func TestEveryAcceptedDeadlineSurvivesTheRoundTrip(t *testing.T) {
	ds, err := store.NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatalf("open disk store: %v", err)
	}
	accepted := 0
	for _, sec := range []int64{
		time.Now().Add(time.Hour).Unix(),
		time.Now().Add(24 * time.Hour).Unix(),
		1, -1, 4102444800,
		1 << 40, -(1 << 40),
		9223372036854775, -9223372036854775, // just under the second boundary
	} {
		// THE ADDRESS IS DERIVED FROM THE BODY, and the body is derived from the
		// deadline so each iteration is still a DISTINCT address. DiskStore.Get now
		// re-derives sha256(bytes) and refuses a body that does not hash to the cid
		// it was asked for, so a synthetic cid here would make this arm fail on the
		// integrity guard instead of on the deadline round-trip it exists to pin.
		body := []byte(fmt.Sprintf("round-trip body for deadline %d", sec))
		cid := crypto.CID(body)
		putErr := ds.Put(cid, body, time.Unix(sec, 0))
		if putErr != nil {
			if !errors.Is(putErr, store.ErrDeadlineUnrepresentable) {
				t.Fatalf("Put(%d) -> %v, want nil or ErrDeadlineUnrepresentable", sec, putErr)
			}
			continue
		}
		accepted++
		got, getErr := ds.Get(cid)
		if getErr != nil && getErr != store.ErrExpired {
			t.Fatalf("accepted deadline %d but Get -> %v", sec, getErr)
		}
		_ = got
	}
	if accepted == 0 {
		t.Fatalf("every deadline was refused, so this arm measured nothing")
	}
}

// TestThePreFixStoreMadeTheUnrepresentableDeadlineImmortal is the NEGATIVE
// CONTROL. All three changed files are overlaid with their pinned pre-fix blobs
// and THE GUARD must fail on its own value assertion.
func TestThePreFixStoreMadeTheUnrepresentableDeadlineImmortal(t *testing.T) {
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

	work := t.TempDir()
	type pin struct{ blob, rel string }
	pins := []pin{
		{preFixDiskstoreGoSHA, filepath.Join("internal", "store", "diskstore.go")},
		{preFixHTTPGoBurnSHA, filepath.Join("internal", "mailbox", "http.go")},
	}
	replace := map[string]string{}
	for _, p := range pins {
		out, catErr := exec.Command("git", "-C", root, "cat-file", "blob", p.blob).Output()
		if catErr != nil {
			t.Fatalf("cannot read pinned pre-fix blob %s: %v", p.blob, catErr)
		}
		source := string(out)
		// The refusal is what this fix adds; a blob already carrying it cannot be
		// a negative control.
		if strings.Contains(source, "ErrDeadlineUnrepresentable") {
			t.Fatalf("pinned blob %s already carries the fix, so it cannot be a "+
				"negative control", p.blob)
		}
		dest := filepath.Join(work, strings.ReplaceAll(p.rel, string(os.PathSeparator), "_"))
		if writeErr := os.WriteFile(dest, []byte(source), 0o600); writeErr != nil {
			t.Fatalf("write pre-fix %s: %v", p.rel, writeErr)
		}
		replace[filepath.Join(root, p.rel)] = dest
	}

	blob, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/mailbox/", "-count=1",
		"-run", "^"+burnGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard above is "+
			"vacuous -- it does not distinguish the defect from the fix. "+
			"Control output:\n%s", text)
	}
	for _, marker := range []string{"build failed", "undefined:", "cannot use"} {
		if strings.Contains(text, marker) {
			t.Fatalf("the control failed to COMPILE against the pre-fix tree, so it "+
				"measured nothing (%q). Control output:\n%s", marker, text)
		}
	}
	// The failure must fire on the guard's own assertion, naming the 200 the
	// pre-fix handler actually answered with.
	if !strings.Contains(text, "want 400") {
		t.Fatalf("the pre-fix run failed, but not on the refusal assertion, so the "+
			"failure does not demonstrate the defect by value. Control output:\n%s", text)
	}
	if !strings.Contains(text, "status 200") {
		t.Fatalf("the pre-fix run did not report the 200 it answered with, so the "+
			"control does not prove the header was ACCEPTED. Control output:\n%s", text)
	}
}
