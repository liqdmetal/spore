package mailbox

// A RETENTION REQUEST THIS TOOL COULD NOT READ BECAME "KEEP IT FOR EVER".
//
// THE DEFECT, MEASURED 2026-12-09 on DESKTOP-V52NF2O
// --------------------------------------------------
// `handlePut` read `X-Burn-Deadline` with `r.Header.Get` and then only acted
// `if err == nil` from `strconv.ParseInt`. Every state it could not parse
// therefore fell through to `deadline = time.Time{}` -- and a zero deadline is
// the store's "never burns" record, which `Mailbox.PutBody` documents in so many
// words: "If deadline is zero the body never burns."
//
// Driven through the real handler over a fresh mailbox dir, reading the store's
// own deadline records straight off disk:
//
//	X-Burn-Deadline           status  .exp written   reaped
//	absent                    200     "0"            never   <- stated policy
//	"not-a-number"            200     "0"            never   <- THE DEFECT
//	"   "                     200     "0"            never   <- THE DEFECT
//	"0"                       200     "0"            never   <- asked for
//	"-1"                      200     "-1"           immediately expired
//	"4102444800" (year 2100)  200     "4102444800"   74 years, uncapped here
//
// So a sender's typo promoted a body into permanent storage, silently, with a
// 200, and NO REAPER CAN EVER FIND IT AGAIN: `DiskStore.Reap` discovers
// candidates by globbing `*.exp`, and a "0" in that file means "no deadline".
// That falsifies the compost half of the at-rest bar on the surface that exists
// to hold ciphertext only until a stated burn.
//
// WHAT THIS PIN GUARDS
// --------------------
// The two states are separated the way this file separates every other pair:
// an ABSENT header still means "no deadline asked for" (the documented
// `PutBody` contract, unchanged), and a header that is PRESENT and cannot be
// read is REFUSED with its reason named. Every in-tree producer formats an
// integer (`relay/client.go`, `relay/relay.go`, `cmd/liveevmsend/main.go`), so
// nothing is broken by the refusal.
//
// THE CONTROL. `go test -overlay` against the pinned pre-fix `http.go` blob,
// required to answer 200 AND leave the body on disk under a never-burns record
// before this pin is allowed to pass. It must fail on the guard's own value
// assertion, never on a build error -- the fix adds no symbol, so an overlay
// that will not compile means the pin is measuring the wrong tree.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

// preFixHTTPGoSHA is a literal BLOB id of internal/mailbox/http.go before this
// fix -- never a revision expression. Read with `git cat-file blob`.
const preFixHTTPGoSHA = "0bbf286092fa0ce36d06f2e25cad0c2c90b83737"

// retentionGuardName is the guard the overlay control re-runs by name.
const retentionGuardName = "TestAnUnreadableRetentionHeaderIsRefusedNotMadePermanent"

// putResult is what one /put did, plus what it left on disk. The disk half is
// the point: a status code alone let the defect through for months.
type putResult struct {
	status   int
	exp      string
	expFound bool
	bodyFile bool
	getErr   error
}

func drivePut(t *testing.T, m *Mailbox, body []byte, header *string) putResult {
	t.Helper()
	cid := crypto.CID(body)
	req := httptest.NewRequest(http.MethodPut,
		"/put/"+hex.EncodeToString(cid[:]), bytes.NewReader(body))
	if header != nil {
		req.Header.Set("X-Burn-Deadline", *header)
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, req)

	out := putResult{status: rec.Code}
	base := filepath.Join(m.Dir(), hex.EncodeToString(cid[:]))
	if raw, err := os.ReadFile(base + ".exp"); err == nil {
		out.exp, out.expFound = string(raw), true
	}
	if _, err := os.Stat(base + ".body"); err == nil {
		out.bodyFile = true
	}
	_, out.getErr = m.Body(cid)
	return out
}

func header(s string) *string { return &s }

// TestAnUnreadableRetentionHeaderIsRefusedNotMadePermanent is THE GUARD.
func TestAnUnreadableRetentionHeaderIsRefusedNotMadePermanent(t *testing.T) {
	m, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}

	for _, tc := range []struct{ name, hdr string }{
		{"not-a-number", "not-a-number"},
		{"whitespace only", "   "},
		{"trailing junk", "1796312540xyz"},
		{"float seconds", "1796312540.5"},
		{"empty string", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := drivePut(t, m, []byte("ct-"+tc.name), header(tc.hdr))
			if res.status != http.StatusBadRequest {
				t.Fatalf("X-Burn-Deadline %q -> status %d, want 400. "+
					"A retention request this tool cannot read must be refused, "+
					"not silently converted into permanent storage. exp=%q stored=%v",
					tc.hdr, res.status, res.exp, res.bodyFile)
			}
			if res.bodyFile {
				t.Fatalf("X-Burn-Deadline %q was refused but the body is ON DISK; "+
					"a 400 must not leave the bytes behind", tc.hdr)
			}
			if res.expFound {
				t.Fatalf("X-Burn-Deadline %q was refused but a deadline record %q "+
					"was written anyway", tc.hdr, res.exp)
			}
		})
	}
}

// TestAnAbsentRetentionHeaderStillMeansNoDeadline pins the OTHER side: the
// documented `PutBody` contract ("deadline zero never burns") must survive this
// fix. A repair that refused absence too would break every existing producer.
func TestAnAbsentRetentionHeaderStillMeansNoDeadline(t *testing.T) {
	m, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	res := drivePut(t, m, []byte("ct-absent"), nil)
	if res.status != http.StatusOK {
		t.Fatalf("absent header -> status %d, want 200 (no deadline requested)",
			res.status)
	}
	if !res.expFound || res.exp != "0" {
		t.Fatalf("absent header must record the never-burns deadline: exp=%q found=%v",
			res.exp, res.expFound)
	}
	if res.getErr != nil {
		t.Fatalf("an explicitly never-burning body must still be fetchable: %v",
			res.getErr)
	}
}

// TestAnExplicitZeroRetentionIsStillHonoured keeps "0" a real answer rather than
// lumping it in with the unreadable states above.
func TestAnExplicitZeroRetentionIsStillHonoured(t *testing.T) {
	m, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	res := drivePut(t, m, []byte("ct-zero"), header("0"))
	if res.status != http.StatusOK {
		t.Fatalf(`X-Burn-Deadline "0" -> status %d, want 200`, res.status)
	}
	if res.exp != "0" {
		t.Fatalf(`X-Burn-Deadline "0" must record "0": %q`, res.exp)
	}
}

// TestAReadableRetentionHeaderIsUnchanged pins that the fix did not disturb the
// paths that already worked: an integer is stored as sent, and a past integer
// still means expired.
func TestAReadableRetentionHeaderIsUnchanged(t *testing.T) {
	m, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}

	future := time.Now().Add(time.Hour).Unix()
	res := drivePut(t, m, []byte("ct-future"), header(strconv.FormatInt(future, 10)))
	if res.status != http.StatusOK {
		t.Fatalf("future integer -> status %d, want 200", res.status)
	}
	if res.exp != strconv.FormatInt(future, 10) {
		t.Fatalf("future integer recorded as %q, want %d", res.exp, future)
	}
	if res.getErr != nil {
		t.Fatalf("an unexpired body must be fetchable: %v", res.getErr)
	}

	past := time.Now().Add(-time.Minute).Unix()
	res = drivePut(t, m, []byte("ct-past"), header(strconv.FormatInt(past, 10)))
	if res.status != http.StatusOK {
		t.Fatalf("past integer -> status %d, want 200 (a stated past burn)", res.status)
	}
	if res.getErr != store.ErrExpired {
		t.Fatalf("a past deadline must read as expired, got %v", res.getErr)
	}
}

// TestTheNeverBurnsRecordIsWhyTheFallThroughWasPermanence grounds the claim in
// the store: a body carrying the "0" record really is invisible to Reap, which
// is what made an unparseable header a promotion to permanent storage rather
// than a harmless default.
func TestTheNeverBurnsRecordIsWhyTheFallThroughWasPermanence(t *testing.T) {
	dir := t.TempDir()
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	body := []byte("ct-never-burns")
	cid := crypto.CID(body)
	if err := m.PutBody(cid, body, time.Time{}); err != nil {
		t.Fatalf("put with zero deadline: %v", err)
	}
	// A year later, and the body is still there because nothing ever looks.
	if n := m.Reap(time.Now().Add(365 * 24 * time.Hour)); n != 0 {
		t.Fatalf("Reap removed %d body(ies) carrying the never-burns record; the "+
			"premise of this pin is that it cannot", n)
	}
	if _, err := m.Body(cid); err != nil {
		t.Fatalf("the never-burns body should still be fetchable: %v", err)
	}
}

// TestThePreFixHandlerPromotedAGarbageHeaderToPermanent is the NEGATIVE CONTROL.
// It drives the pinned pre-fix source through `go test -overlay` and requires
// THE GUARD to fail on its own assertion.
func TestThePreFixHandlerPromotedAGarbageHeaderToPermanent(t *testing.T) {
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
	out, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixHTTPGoSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixHTTPGoSHA, err)
	}
	source := string(out)
	// The sentinel is the pre-fix FAIL-OPEN shape: a parsed value only when
	// ParseInt succeeds, with no `else` refusing. Both spellings must be gone
	// from a fixed file and present in a pre-fix one.
	if !strings.Contains(source, "if sec, err := strconv.ParseInt(hdr, 10, 64); err == nil {") {
		t.Fatalf("the pinned blob lacks the pre-fix spelling; the pin is aimed at "+
			"the wrong artifact. blob=%s", preFixHTTPGoSHA)
	}
	if strings.Contains(source, "omit the header to ask for no deadline") {
		t.Fatalf("the pinned blob already carries the fix, so it cannot be a "+
			"negative control. blob=%s", preFixHTTPGoSHA)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "http.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix http.go: %v", err)
	}
	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "http.go"): replacement,
		},
	}
	blob, err := json.Marshal(overlay)
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/mailbox/", "-count=1",
		"-run", "^"+retentionGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard above is "+
			"vacuous -- it does not distinguish the defect from the fix. "+
			"Control output:\n%s", text)
	}
	if strings.Contains(text, "build failed") ||
		strings.Contains(text, "undefined:") ||
		strings.Contains(text, "cannot use") {
		t.Fatalf("the control failed to COMPILE against the pre-fix tree, so it "+
			"measured nothing. Control output:\n%s", text)
	}
	// The failure must fire on the guard's own value assertion, naming the
	// status it actually got -- not on some unrelated breakage.
	if !strings.Contains(text, "want 400") {
		t.Fatalf("the pre-fix run failed, but not on the refusal assertion, so the "+
			"failure does not demonstrate the defect by value. Control output:\n%s",
			text)
	}
	if !strings.Contains(text, "status 200") && !strings.Contains(text, "-> status 200") {
		t.Fatalf("the pre-fix run did not report the 200 it answered with, so the "+
			"control does not prove the header was ACCEPTED. Control output:\n%s",
			text)
	}
}
