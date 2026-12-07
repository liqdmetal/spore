package store

// A BODY READ OFF DISK IS STILL A BODY SOMEONE HANDS YOU.
//
// THE MEASURED DEFECT (2026-12-22, DESKTOP-V52NF2O)
// -------------------------------------------------
// Every other substrate in this package re-derives the address on its read leg
// -- httpstore.go:134, ipfsstore.go:323, irohstore.go:328, multistore.go:219 --
// and the two transport surfaces that terminate a sender's bytes verify the
// push (store.Server's PUT at d18ae83, the mailbox's /put). DiskStore, the
// durable substrate behind `spore daemon`, the mailbox, the relay and
// peerstore, verified NOTHING: the filename was the address and the contents
// were never re-derived from it.
//
// Driving the real DiskStore, then the real store.Server.Handler over it:
//
//	Put(cid, good)                -> ok
//	<cid>.body overwritten on disk
//	DiskStore.Get(cid)            -> err=<nil>, "A COMPLETELY DIFFERENT BODY",
//	                                 hashes_to_cid=false
//	HTTP GET /body/<cid>          -> 200, the same wrong bytes
//
// So ciphertext that no longer hashes to its own address was served to the
// recipient, whose next move is to DECRYPT it. Corrupt-at-rest is the ordinary
// way this happens -- bit rot, a partial restore, another tool in the directory,
// an attacker with write access -- and it is the exact class ROADMAP-PRODUCTION
// T6 names: "a body is accepted only if sha256(body) == the CID the pointer
// references. No body is served because it looks like the right size or the
// relay said so."
//
// WHY THIS IS THE RIGHT LAYER. IPC023's fix on the client (httpstore.go) proves
// what arrived over one transport; it cannot speak for the mailbox's own store,
// the relay's held bodies, peerstore's hold, or `spore doctor` reading bodies
// directly. The substrate every one of those sits on is this one.
//
// MEASURED-AND-OPEN, stated rather than implied: MemStore.Get still does not
// verify (in-process, so a mismatch there means a caller mis-addressed its own
// Put), and an HTTPStore client reading through this handler now gets a generic
// 500 rather than ErrBodyMismatch -- the bytes are still refused, but the
// CLASSIFICATION is lost on that path. Both are recorded by arms below so
// neither can be mistaken for covered, and a future fix must update them.
//
// CLOSED 2026-12-06: the classification half is fixed and the arm that recorded
// it now asserts the closure. The handler classified refusals by ERROR
// IDENTITY (`switch err { case ErrExpired: }`), which only holds for a substrate
// returning the bare sentinel, and answered a generic 500 for a body that does
// not hash. MEASURED on a substrate returning fmt.Errorf("wraps: %w",
// ErrExpired): GET -> 500 "wraps: store: expired", so an EXPIRED body read as a
// SERVER FAULT, and those remedies are opposite. Two changes, both pinned
// below: the switch became `errors.Is` arms (so a wrapped sentinel classifies
// the same as a bare one), and a body-mismatch refusal now carries
// X-Spore-Cause: body-mismatch, which the client maps to ErrBodyMismatch.
// MemStore.Get still verifies NOTHING -- that half is genuinely open and its
// arm is unchanged.

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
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

// preFixDiskstoreReadBlob is internal/store/diskstore.go as it stood before
// this fix. A literal BLOB id, never `HEAD~1` and never `HEAD`: a revision
// expression moves and the control would then measure a different file.
const preFixDiskstoreReadBlob = "46db91c281e93664df1c0b71b1b2397319c97523"

// diskStoreReadGuardName is the guard the overlay control re-runs by name.
const diskStoreReadGuardName = "TestACorruptBodyOnDiskIsNotServedAsMail"

// corruptAt writes `lie` over the body file that `cid` names.
func corruptAt(t *testing.T, s *DiskStore, cid [32]byte, lie []byte) {
	t.Helper()
	if err := os.WriteFile(s.bodyPath(cid), lie, 0o600); err != nil {
		t.Fatalf("corrupt %x: %v", cid, err)
	}
}

// --------------------------------------------------------------- the guard --

// TestACorruptBodyOnDiskIsNotServedAsMail is THE GUARD: the bytes replaced
// under a live address do not come back, the refusal names both addresses, and
// it is ErrBodyMismatch rather than a missing-body error so a caller can tell
// substitution from absence.
func TestACorruptBodyOnDiskIsNotServedAsMail(t *testing.T) {
	s, err := NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	good := []byte("the real ciphertext for this cid")
	lie := []byte("A COMPLETELY DIFFERENT BODY")
	cid := crypto.CID(good)
	if sha256.Sum256(lie) == cid {
		t.Fatal("fixture error: the two bodies collide, so this arm cannot bite")
	}
	if err := s.Put(cid, good, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	corruptAt(t, s, cid, lie)

	got, err := s.Get(cid)
	if err == nil {
		t.Fatalf("Get served a body that does not hash to its own address: %q. "+
			"The caller's next move is to decrypt these bytes.", got)
	}
	if !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("refused with %v, want ErrBodyMismatch so a caller can tell a "+
			"substituted body from a missing or expired one", err)
	}
	if len(got) != 0 {
		t.Fatalf("the refused body was ALSO returned (%q); a refusal that hands "+
			"back the bytes is not a refusal", got)
	}
	if !strings.Contains(err.Error(), "want") || !strings.Contains(err.Error(), "got") {
		t.Fatalf("the refusal does not name both addresses (%q); an operator "+
			"cannot tell what the file should have been", err)
	}
}

// TestAnIntactBodyIsStillServed stops every arm above from passing on a store
// that refuses reads outright, which would destroy the messenger.
func TestAnIntactBodyIsStillServed(t *testing.T) {
	s, err := NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("intact ciphertext, addressed by its own hash")
	cid := crypto.CID(body)
	if err := s.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(cid)
	if err != nil {
		t.Fatalf("an intact body was refused: %v", err)
	}
	if string(got) != string(body) {
		t.Fatalf("served %q, want %q", got, body)
	}
}

// TestARefusedBodyIsNotDeleted pins that the refusal is a READ failure, not a
// reap: the bytes stay on disk so an operator can diagnose the corruption. A
// store that silently deletes on a hash mismatch turns every bit-flip into
// data loss.
func TestARefusedBodyIsNotDeleted(t *testing.T) {
	s, err := NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cid := crypto.CID([]byte("expected body"))
	if err := s.Put(cid, []byte("expected body"), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	corruptAt(t, s, cid, []byte("corrupted on disk"))
	if _, err := s.Get(cid); err == nil {
		t.Fatal("no refusal")
	}
	if _, statErr := os.Stat(s.bodyPath(cid)); statErr != nil {
		t.Fatalf("the refused body was removed from disk (%v); a hash refusal "+
			"must not destroy the evidence", statErr)
	}
}

// TestExpiryIsJudgedBeforeIntegrity keeps the two refusals in the order that
// gives the caller the right remedy: an EXPIRED body is gone (stop asking) even
// if it is also corrupt (which would otherwise say "change the store").
func TestExpiryIsJudgedBeforeIntegrity(t *testing.T) {
	s, err := NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cid := crypto.CID([]byte("expiring body"))
	if err := s.Put(cid, []byte("expiring body"), time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	corruptAt(t, s, cid, []byte("also corrupt"))
	if _, err := s.Get(cid); err != ErrExpired {
		t.Fatalf("Get = %v, want ErrExpired: an expired body's bytes are moot, "+
			"and reporting corruption there sends the caller to fix a store "+
			"they should be abandoning", err)
	}
}

// TestATruncatedBodyIsRefusedTheSameWay: a partial restore leaves a prefix of
// the ciphertext, which fails the same hash test. It must not be served as a
// short-but-valid body.
func TestATruncatedBodyIsRefusedTheSameWay(t *testing.T) {
	s, err := NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("a body long enough that a prefix is a distinct string")
	cid := crypto.CID(body)
	if err := s.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	corruptAt(t, s, cid, body[:len(body)/2])
	got, err := s.Get(cid)
	if err == nil {
		t.Fatalf("a truncated body was served (%q)", got)
	}
	if !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("truncation reported as %v, want ErrBodyMismatch", err)
	}
}

// TestTheHandlerDoesNotServeACorruptBodyAs200 is the same defect measured one
// layer up, on the surface `spore daemon` actually puts on the listen address.
func TestTheHandlerDoesNotServeACorruptBodyAs200(t *testing.T) {
	dir := t.TempDir()
	ds, err := NewDiskStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(ds, time.Hour)
	defer srv.Stop()

	body := []byte("ciphertext the recipient would decrypt")
	cid := crypto.CID(body)
	if err := ds.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	corruptAt(t, ds, cid, []byte("A COMPLETELY DIFFERENT BODY"))

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	resp, err := http.Get(fmt.Sprintf("%s/body/%x", ts.URL, cid))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("GET /body served a corrupt body as 200; the recipient's " +
			"next move is to decrypt it")
	}
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500: the store's own copy is corrupt, which "+
			"is a server fault and not the client's", resp.StatusCode)
	}
}

// ------------------------------------------------- measured-and-open records --

// TestMemStoreRefusesAMisaddressedBody is the CLOSED form of the arm that used
// to assert the opposite here. It recorded an open defect: MemStore verified
// nothing on its read leg while DiskStore, HTTPStore, IPFS, iroh and MultiStore
// all re-derived the address.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O through the real Put/Get pair, BEFORE
// this fix:
//
//	Put(wrong, lie)          -> nil
//	Get(wrong)               -> lie, nil
//	crypto.CID(lie) != wrong -> true
//
// The record's own stated reason for leaving it open was that "the bytes never
// leave the process, so a mismatch means a caller mis-addressed its own Put
// rather than that a substrate lied". That reason is measured WRONG about where
// MemStore is reachable: cmd/spore/main.go builds one for the session endpoint
// (:320) and the daemon paths (:912, :1096), e2cmd.go:1210 and relaycmd.go:101
// do too, and internal/relay documents MemStore as a supported backend. Those
// are exactly the surfaces a remote peer's bytes arrive on, so a mis-addressed
// body there is a lie told by a peer, not a local mistake.
//
// The assertion is now INVERTED rather than deleted, and the arm keeps the same
// fixture so a future regression lands here with the same evidence.
func TestMemStoreRefusesAMisaddressedBody(t *testing.T) {
	m := NewMemStore()
	lie := []byte("a body stored under an address it does not hash to")
	wrong := crypto.CID([]byte("some other body entirely"))
	// Planted DIRECTLY, not through Put. MemStore.Put now REFUSES a misaddressed
	// body, so a fixture that went through the write path would be stopped there
	// and this arm would never reach the read leg it exists to measure. The state
	// it needs -- bytes in the store under the wrong address -- is what a
	// corrupted or substituted object looks like, and a direct write is the only
	// way to construct it now.
	plantMisaddressed(t, m, wrong, lie, time.Time{})
	got, err := m.Get(wrong)
	if !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("MemStore served a body that does not hash to the requested "+
			"address (err=%v, %q): the recipient's next move is to decrypt a "+
			"body a peer addressed wrongly", err, got)
	}
	if got != nil {
		t.Fatalf("the refusal returned %q: a refusal that hands back the body it "+
			"refused is not a refusal", got)
	}
}

// TestTheClientClassifiesASubstrateCorruption is the CLOSED form of the arm
// above. It asserted that the client could NOT tell corruption from a server
// fault; the cause now crosses the boundary, so the assertion is inverted.
//
// MEASURED 2026-12-06 on DESKTOP-V52NF2O, real Server over a real DiskStore with
// the body file corrupted at that address, BEFORE this fix:
//
//	resp.StatusCode                 500
//	resp.Header.Get("X-Spore-Cause") ""
//	client err   store: get 500 Internal Server Error: 500 Internal Server Error
//	errors.Is(err, ErrBodyMismatch)  false
//	errors.Is(err, ErrNotFound)      false
//	errors.Is(err, ErrExpired)       false
//
// The bytes were refused either way -- T6 held on this leg even then -- so the
// only thing at stake is the CLASSIFICATION, and the remedies it selects are
// opposite: a corrupt substrate says replace or distrust the store, a server
// fault says retry it.
func TestTheClientClassifiesASubstrateCorruption(t *testing.T) {
	dir := t.TempDir()
	ds, err := NewDiskStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(ds, time.Hour)
	defer srv.Stop()
	body := []byte("ciphertext")
	cid := crypto.CID(body)
	if err := ds.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	corruptAt(t, ds, cid, []byte("corrupt"))

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// The header is asserted on the WIRE, not only through the client: a
	// client that guessed the cause from the status alone would pass the arm
	// below while the server still said nothing, and the server is the party
	// that knows.
	resp, err := ts.Client().Get(ts.URL + "/body/" + fmt.Sprintf("%x", cid[:]))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("corrupt body answered %d; expected the refusal to stay a 500 "+
			"(changing the STATUS is a separate decision from classifying it)",
			resp.StatusCode)
	}
	if cause := resp.Header.Get(CauseHeader); cause != CauseBodyMismatch {
		t.Fatalf("the server answered a corrupt body with %s=%q, so the client "+
			"has no machine-readable cause to map: this is the gap this arm now "+
			"closes", CauseHeader, cause)
	}

	cl, err := NewHTTPStore(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cl.Get(cid)
	if err == nil {
		t.Fatalf("the client accepted corrupt bytes (%q): T6 is violated end "+
			"to end", got)
	}
	if got != nil {
		t.Fatalf("a refused body came back WITH bytes (%q): a refusal that "+
			"hands back the body it refused is not a refusal", got)
	}
	if !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("the client refuses the bytes but reports them as %v; a caller "+
			"cannot tell a corrupt substrate from a failing server, and those "+
			"want opposite remedies", err)
	}
	// The other two sentinels must stay FALSE, or the mapping is a catch-all
	// that would send every body-store fault down the corruption path.
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrExpired) {
		t.Fatalf("a corrupt body also matches a missing or expired sentinel "+
			"(%v), so the classification is not distinct", err)
	}
}

// wrappedExpiryStore is a substrate that returns ErrExpired WRAPPED, which is
// ordinary Go: `fmt.Errorf("wraps: %w", ErrExpired)` adds context and keeps
// errors.Is working. The handler used to compare the error by IDENTITY
// (`switch err { case ErrExpired: }`), so a wrapped sentinel did not match.
type wrappedExpiryStore struct{ MemStore }

func (w *wrappedExpiryStore) Get(cid [32]byte) ([]byte, error) {
	return nil, fmt.Errorf("wraps: %w", ErrExpired)
}

// TestAWrappedExpiryIsNotReportedAsAServerFault pins the SECOND half of the same
// switch defect, which the recorded-open arm never named.
//
// MEASURED 2026-12-06 on DESKTOP-V52NF2O against this substrate, BEFORE the fix:
//
//	GET /body/<cid>   ->  500  "wraps: store: expired"
//	client.Get(cid)   ->  errors.Is(err, ErrExpired) = FALSE
//
// An EXPIRED body was reported as a SERVER FAULT. This is worse than a missing
// classification: the receipt says retry the store, and the retention decision
// was final. The bare-sentinel arm above cannot see it, because `switch err`
// matched the bare value perfectly -- which is why this arm exists separately
// rather than as a second assertion in that one.
//
// A REFUSAL STILL HAS TO HAPPEN. The arm asserts the 410 as well as the client's
// reading of it, so a "fix" that mapped the error but served the body would
// fail here.
func TestAWrappedExpiryIsNotReportedAsAServerFault(t *testing.T) {
	ws := &wrappedExpiryStore{}
	srv := NewServer(ws, time.Hour)
	defer srv.Stop()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	var cid [32]byte
	copy(cid[:], []byte("any address; the substrate answers expired for all of them"))
	resp, err := ts.Client().Get(ts.URL + "/body/" + fmt.Sprintf("%x", cid[:]))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("a WRAPPED ErrExpired answered %d, not 410: an expiry is being "+
			"reported as a server fault, so the caller is told to retry a store "+
			"whose retention decision was final", resp.StatusCode)
	}

	cl, err := NewHTTPStore(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cl.Get(cid)
	if err == nil {
		t.Fatalf("an expired body came back with bytes (%q)", got)
	}
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("the client reports an expired body as %v, so errors.Is(err, "+
			"ErrExpired) is false and a caller cannot branch on expiry", err)
	}
}

// TestAnUnknownCauseIsNotMappedToASentinel pins the FAIL-CLOSED side of the
// header: a server that states no cause, or one this client does not know, must
// keep the generic error. Without this arm the header would be a field a
// HOSTILE server chooses, letting it dictate the client's remedy.
//
// THE LIST HOLDS NO WHITESPACE VARIANT ON PURPOSE, and my first draft had one
// (`"body-mismatch "`) and this arm went RED on it. The reason is transport,
// not policy: HTTP header values are whitespace-trimmed at the protocol layer,
// so a server sending a trailing space delivers the exact string, and matching
// it is correct. Asserting otherwise would have pinned a claim about HTTP that
// HTTP does not make. What this arm can honestly pin is that a cause the client
// genuinely does not recognise -- empty, a different word, or a different CASE
// -- is never mapped onto a sentinel.
func TestAnUnknownCauseIsNotMappedToASentinel(t *testing.T) {
	for _, cause := range []string{"", "server-fault", "BODY-MISMATCH", "body-mismatch-x"} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cause != "" {
				w.Header().Set(CauseHeader, cause)
			}
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		cl, err := NewHTTPStore(ts.URL)
		if err != nil {
			ts.Close()
			t.Fatal(err)
		}
		var cid [32]byte
		_, err = cl.Get(cid)
		ts.Close()
		if err == nil {
			t.Fatalf("cause %q: a 500 came back as a served body", cause)
		}
		for _, sentinel := range []error{ErrBodyMismatch, ErrNotFound, ErrExpired} {
			if errors.Is(err, sentinel) {
				t.Fatalf("cause %q mapped a server fault onto %v; an unknown or "+
					"absent cause must stay generic or a hostile server picks the "+
					"client's remedy", cause, sentinel)
			}
		}
	}
}

// -------------------------------------------------------- NEGATIVE CONTROL --

// TestThePreFixReadLegServedTheWrongBytes is the mandatory negative control, by
// value on the pre-fix blob. It overlays ONLY diskstore.go (the fix adds no
// symbol this package's tests name) and re-runs the guard in a subprocess,
// demanding a FAILURE -- so this pin fails if the defect never existed and
// fails if the pinned blob is not the file under test.
func TestThePreFixReadLegServedTheWrongBytes(t *testing.T) {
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
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go toolchain on PATH, cannot run the by-value control")
	}
	out, catErr := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixDiskstoreReadBlob).Output()
	if catErr != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixDiskstoreReadBlob, catErr)
	}
	source := string(out)
	// Pin the ARTIFACT, not the topic: the blob must BE the read leg before the
	// fix, so it must contain that function and must not yet re-derive the hash.
	if strings.Contains(source, "ErrBodyMismatch") {
		t.Fatalf("the pinned blob already refuses a mismatched body, so this "+
			"control would measure nothing (blob %s)", preFixDiskstoreReadBlob)
	}
	for _, anchor := range []string{
		"func (s *DiskStore) Get(cid [32]byte) ([]byte, error) {",
		"raw, err := io.ReadAll(io.LimitReader(f, int64(maxBodyBytes)+1))",
		"return raw, nil",
	} {
		if !strings.Contains(source, anchor) {
			t.Fatalf("the pinned blob does not contain %q, so the control is "+
				"reading something other than the store's own read path", anchor)
		}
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
		"-run", "^"+diskStoreReadGuardName+"$", "-count=1", "-overlay", overlayPath)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)
	if runErr == nil {
		t.Fatalf("the guard PASSED against the pre-fix read leg, which serves a "+
			"body that does not hash to its own address -- so the guard measures "+
			"nothing.\noutput:\n%s", lastLines(text, 12))
	}
	// A control that dies of a BUILD error has measured nothing: the overlay
	// must compile and fail on the guard's own assertion.
	if strings.Contains(text, "build failed") ||
		strings.Contains(text, "cannot find") ||
		strings.Contains(text, "[build constraints") ||
		strings.Contains(text, "undefined:") {
		t.Fatalf("the control died of a build error instead of the defect, so "+
			"it measured nothing:\n%s", lastLines(text, 12))
	}
	if !strings.Contains(text, "FAIL") {
		t.Fatalf("the control did not report a test failure at all:\n%s",
			lastLines(text, 12))
	}
}

// lastLines keeps a control's failure output inside a readable size.
func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
