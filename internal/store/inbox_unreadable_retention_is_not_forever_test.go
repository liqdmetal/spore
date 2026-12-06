package store

// AN INBOX RETENTION REQUEST THIS HANDLER COULD NOT READ BECAME "KEEP IT FOR
// EVER" -- on the surface `spore daemon` actually serves.
//
// THE DEFECT, MEASURED 2026-12-20 on DESKTOP-V52NF2O
// -------------------------------------------------
// `Server.Handler`'s PUT branch read `X-Burn-Deadline` with `r.Header.Get` and
// only assigned a deadline `if err == nil` from `strconv.ParseInt`. An ABSENT
// header and an UNREADABLE one therefore took the identical path, and a zero
// deadline is the store's never-expires record. Driven through the real handler
// over a DiskStore, with the deadline records read straight off disk:
//
//	X-Burn-Deadline        PUT  .exp    reaped     GET /body
//	absent                 200  "0"     never      200  <- stated contract
//	"not-a-number"         200  "0"     never      200  <- THE DEFECT
//	"12x"                  200  "0"     never      200  <- THE DEFECT
//	""                     200  "0"     never      200  <- THE DEFECT
//	"-9223372036854775808" 500  none    n/a        404
//
// `DiskStore.Reap` discovers candidates by globbing `*.exp`, and "0" in that
// file means "no deadline", so a sender's typo returned 200 and no reaper could
// ever find the body again: the compost half of the at-rest bar falsified on the
// inbox that exists to hold ciphertext only until a stated burn.
//
// The mailbox's own `/put` closed this exact class on 2026-12-09. This handler
// -- a SECOND, independent copy of the same fail-open shape, wired by
// cmd/spore/main.go onto the daemon's listen address -- kept it.
//
// The fix separates the two states: PRESENT and unreadable is refused with its
// reason named; ABSENT still means "no deadline asked for", which is the
// documented Store contract every in-tree producer relies on (httpstore.go,
// relay/client.go, relay/relay.go, cmd/liveevmsend/main.go all format an
// integer). A deadline the store cannot hold is now a 400 like the mailbox's,
// because the client chose the value and is the party that can fix it.
//
// THE CONTROL. `go test -overlay` against the pinned pre-fix blob, required to
// answer 200 AND leave the body on disk under a never-burns record before this
// pin may pass. It must fail on the guard's own status assertion, never on a
// build error: the fix adds no symbol.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
)

// preFixHTTPServerGoBlob is a literal BLOB id of internal/store/httpserver.go
// before this fix -- never a revision expression. Read with `git cat-file blob`.
const preFixHTTPServerGoBlob = "ee8b4ac7772910097fad774b21a2c8543ca9dd6a"

// inboxRetentionGuardName is the guard the overlay control re-runs by name.
const inboxRetentionGuardName = "TestAnUnreadableInboxRetentionRequestIsRefusedNotEmpty"

// inboxTestCIDHex is a literal 32-byte address used ONLY where the store is
// driven directly (DiskStore names bodies by the cid and never hashes the
// payload, so a literal is honest there).
//
// IT IS NOT USED FOR THE HANDLER any more. Server.Handler now refuses a PUT
// whose body does not hash to its cid (2026-12-21), so a request built with
// this literal answered 400 and three arms here failed for a reason unrelated
// to the deadline they pin. Those arms derive the cid through inboxCIDHex(body)
// below.
const inboxTestCIDHex = "abababababababababababababababababababababababababababababababab"

// inboxCIDHex is the cid of a body: sha256(body), which is what the handler
// now demands. Kept beside the literal so it is obvious which call site is
// which.
func inboxCIDHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// inboxPut is what one PUT did, plus what it left on disk. The disk half is the
// point: a status code alone let this defect through for months.
type inboxPut struct {
	status   int
	exp      string
	expFound bool
	bodyFile bool
	getErr   error
}

// driveInboxPut drives the REAL handler. httptest.NewRequest + ServeHTTP is
// used rather than a live server because net/http drops a header whose value is
// the empty string, so a transport round trip cannot express "present but
// empty" at all -- that state is one of the four the defect collapsed.
func driveInboxPut(t *testing.T, srv *Server, dir string, body []byte, header *string) inboxPut {
	t.Helper()
	cidHex := inboxCIDHex(body)
	req := httptest.NewRequest(http.MethodPut, "/body/"+cidHex, bytes.NewReader(body))
	if header != nil {
		req.Header.Set("X-Burn-Deadline", *header)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	var cid [32]byte
	raw, err := hex.DecodeString(cidHex)
	if err != nil || len(raw) != 32 {
		t.Fatalf("test CID %q is not 32 bytes of hex: %v", cidHex, err)
	}
	copy(cid[:], raw)

	out := inboxPut{status: rec.Code}
	base := filepath.Join(dir, cidHex)
	if raw, err := os.ReadFile(base + ".exp"); err == nil {
		out.exp, out.expFound = string(raw), true
	}
	if _, err := os.Stat(base + ".body"); err == nil {
		out.bodyFile = true
	}
	_, out.getErr = srv.store.Get(cid)
	return out
}

// freshInbox opens a DiskStore in a temp dir with a reaper interval long enough
// that no pass can remove a body mid-arm.
func freshInbox(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	ds, err := NewDiskStore(dir)
	if err != nil {
		t.Fatalf("open disk store: %v", err)
	}
	return NewServer(ds, time.Hour), dir
}

func inboxHeader(s string) *string { return &s }

// TestAnUnreadableInboxRetentionRequestIsRefusedNotEmpty is THE GUARD: every
// state the handler cannot read is refused with its reason named, and nothing is
// written to disk.
func TestAnUnreadableInboxRetentionRequestIsRefusedNotEmpty(t *testing.T) {
	for _, tc := range []struct{ name, hdr string }{
		{"not-a-number", "not-a-number"},
		{"whitespace only", "   "},
		{"trailing junk", "1796312540xyz"},
		{"float seconds", "1796312540.5"},
		{"empty string", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, dir := freshInbox(t)
			defer srv.Stop()
			res := driveInboxPut(t, srv, dir, []byte("ct-"+tc.name), inboxHeader(tc.hdr))
			if res.status != http.StatusBadRequest {
				t.Fatalf("X-Burn-Deadline %q -> status %d, want 400. A retention "+
					"request this inbox cannot read must be refused, not silently "+
					"converted into permanent storage. exp=%q stored=%v",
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

// TestAnAbsentInboxRetentionHeaderStillMeansNoDeadline pins the OTHER side: the
// documented Store contract ("a zero deadline never burns") must survive this
// fix. A repair that refused absence too would break every existing producer.
func TestAnAbsentInboxRetentionHeaderStillMeansNoDeadline(t *testing.T) {
	srv, dir := freshInbox(t)
	defer srv.Stop()
	res := driveInboxPut(t, srv, dir, []byte("ct-absent"), nil)
	if res.status != http.StatusOK {
		t.Fatalf("absent header -> status %d, want 200 (no deadline requested)", res.status)
	}
	if !res.expFound || res.exp != "0" {
		t.Fatalf("absent header must record the never-burns deadline: exp=%q found=%v",
			res.exp, res.expFound)
	}
	if res.getErr != nil {
		t.Fatalf("an explicitly never-burning body must still be fetchable: %v", res.getErr)
	}
}

// TestAnExplicitZeroInboxRetentionIsStillHonoured keeps "0" a real answer rather
// than lumping it in with the unreadable states above.
func TestAnExplicitZeroInboxRetentionIsStillHonoured(t *testing.T) {
	srv, dir := freshInbox(t)
	defer srv.Stop()
	res := driveInboxPut(t, srv, dir, []byte("ct-zero"), inboxHeader("0"))
	if res.status != http.StatusOK {
		t.Fatalf(`X-Burn-Deadline "0" -> status %d, want 200`, res.status)
	}
	if res.exp != "0" {
		t.Fatalf(`X-Burn-Deadline "0" must record "0": %q`, res.exp)
	}
}

// TestAReadableInboxRetentionHeaderIsUnchanged pins that the fix did not disturb
// the paths that already worked: an integer is stored as sent, a past integer
// still means expired, and the client's own unrepresentable value is blamed on
// the client (400) rather than on the server (500).
func TestAReadableInboxRetentionHeaderIsUnchanged(t *testing.T) {
	srv, dir := freshInbox(t)
	defer srv.Stop()

	future := time.Now().Add(time.Hour).Unix()
	res := driveInboxPut(t, srv, dir, []byte("ct-future"), inboxHeader(strconv.FormatInt(future, 10)))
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
	res = driveInboxPut(t, srv, dir, []byte("ct-past"), inboxHeader(strconv.FormatInt(past, 10)))
	if res.status != http.StatusOK {
		t.Fatalf("past integer -> status %d, want 200 (a stated past burn)", res.status)
	}
	if !errors.Is(res.getErr, ErrExpired) {
		t.Fatalf("a past deadline must read as expired, got %v", res.getErr)
	}
}

// TestAnUnrepresentableInboxDeadlineIsTheClientsFault pins the second half of
// the fix: the store's refusal is correct and pre-existing, but answering 500
// blamed the server for a value the client chose.
func TestAnUnrepresentableInboxDeadlineIsTheClientsFault(t *testing.T) {
	srv, dir := freshInbox(t)
	defer srv.Stop()
	res := driveInboxPut(t, srv, dir, []byte("ct-unrepresentable"),
		inboxHeader("-9223372036854775808"))
	if res.status != http.StatusBadRequest {
		t.Fatalf("an unrepresentable deadline -> status %d, want 400: the client "+
			"chose the value it cannot be given", res.status)
	}
	if res.bodyFile {
		t.Fatalf("a refused unrepresentable deadline left the body ON DISK")
	}
}

// TestTheNeverBurnsRecordIsWhyTheInboxFallThroughWasPermanence grounds the claim
// in the store: a body carrying the "0" record really is invisible to Reap,
// which is what made an unparseable header a promotion to permanent storage
// rather than a harmless default.
func TestTheNeverBurnsRecordIsWhyTheInboxFallThroughWasPermanence(t *testing.T) {
	// THE ADDRESS IS DERIVED FROM THE BODY. This arm drives DiskStore directly,
	// and DiskStore.Get now re-derives sha256(bytes) and refuses a body that does
	// not hash to the cid it was asked for — so the old literal here would make
	// the arm fail on the integrity guard instead of on the never-burns record
	// it exists to pin.
	body := []byte("ct-never-burns")
	cid := crypto.CID(body)

	srv, _ := freshInbox(t)
	defer srv.Stop()
	if err := srv.store.Put(cid, body, time.Time{}); err != nil {
		t.Fatalf("put with zero deadline: %v", err)
	}
	if n := srv.store.Reap(time.Now().Add(365 * 24 * time.Hour)); n != 0 {
		t.Fatalf("Reap removed %d body(ies) carrying the never-burns record; the "+
			"premise of this pin is that it cannot", n)
	}
	if _, err := srv.store.Get(cid); err != nil {
		t.Fatalf("the never-burns body should still be fetchable: %v", err)
	}
}

// TestThePreFixInboxHandlerPromotedAGarbageHeaderToPermanent is the NEGATIVE
// CONTROL. It drives the pinned pre-fix source through `go test -overlay` and
// requires THE GUARD to fail on its own status assertion.
func TestThePreFixInboxHandlerPromotedAGarbageHeaderToPermanent(t *testing.T) {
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
		preFixHTTPServerGoBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixHTTPServerGoBlob, err)
	}
	source := string(out)
	// The sentinel is the pre-fix FAIL-OPEN shape: a parsed value only when
	// ParseInt succeeds, with no `else` refusing. Both spellings must be gone
	// from a fixed file and present in a pre-fix one.
	if !strings.Contains(source, `if hdr := r.Header.Get("X-Burn-Deadline"); hdr != "" {`) {
		t.Fatalf("the pinned blob lacks the pre-fix spelling; the pin is aimed at "+
			"the wrong artifact. blob=%s", preFixHTTPServerGoBlob)
	}
	if !strings.Contains(source, "err == nil {") {
		t.Fatalf("the pinned blob lacks the pre-fix fail-open ParseInt clause. blob=%s",
			preFixHTTPServerGoBlob)
	}
	if strings.Contains(source, "omit the header to ask for no deadline") {
		t.Fatalf("the pinned blob already carries the fix, so it cannot be a "+
			"negative control. blob=%s", preFixHTTPServerGoBlob)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "httpserver.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix httpserver.go: %v", err)
	}
	pkgDir := filepath.Join(root, "internal", "store")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "httpserver.go"): replacement,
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

	cmd := exec.Command("go", "test", "./internal/store/", "-count=1",
		"-run", "^"+inboxRetentionGuardName+"$", "-overlay", overlayPath)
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
			"failure does not demonstrate the defect by value. Control output:\n%s", text)
	}
	if !strings.Contains(text, "status 200") && !strings.Contains(text, "-> status 200") {
		t.Fatalf("the pre-fix run did not report the 200 it answered with, so the "+
			"control does not prove the header was ACCEPTED. Control output:\n%s", text)
	}
}
