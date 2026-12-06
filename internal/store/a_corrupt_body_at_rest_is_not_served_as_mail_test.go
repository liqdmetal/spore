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

// TestMemStoreStillServesAMisaddressedBody RECORDS AN OPEN DEFECT so it cannot
// be mistaken for covered by the fix above. MemStore verifies nothing either,
// and it is reachable from the handler (`store.NewMemStore` is what most of
// this package's own tests wire up). It is left open deliberately: the bytes
// never leave the process, so a mismatch there means a caller mis-addressed its
// own Put rather than that a substrate lied. When someone closes it, this arm
// fails and the record gets updated.
func TestMemStoreStillServesAMisaddressedBody(t *testing.T) {
	m := NewMemStore()
	lie := []byte("a body stored under an address it does not hash to")
	wrong := crypto.CID([]byte("some other body entirely"))
	if err := m.Put(wrong, lie, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, err := m.Get(wrong); err != nil || string(got) != string(lie) {
		t.Fatalf("MemStore now refuses an addressed mismatch (err=%v, %q): the "+
			"open item recorded here has been CLOSED -- update this arm and the "+
			"header of this file rather than deleting it", err, got)
	}
}

// TestTheClientStillCannotClassifyASubstrateCorruption RECORDS the second open
// item: HTTPStore refuses the bytes (T6 holds end to end) but reports a generic
// status rather than ErrBodyMismatch, because the handler's 500 carries no
// machine-readable cause the client parses. So the caller knows it got no body
// and cannot tell corruption from a server fault.
func TestTheClientStillCannotClassifyASubstrateCorruption(t *testing.T) {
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
	cl, err := NewHTTPStore(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cl.Get(cid)
	if err == nil {
		t.Fatalf("the client accepted corrupt bytes (%q): T6 is violated end "+
			"to end, which is worse than the classification gap this arm "+
			"records", got)
	}
	if errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("the client now classifies substrate corruption as "+
			"ErrBodyMismatch (%v): the open item recorded here has been "+
			"CLOSED -- update this arm rather than deleting it", err)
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
