package store

// A STORE THAT SAYS 200 IS NOT PROOF THAT THE BODY IS THE ONE THAT WAS ASKED FOR.
//
// THE MEASURED DEFECT
// -------------------
// Every other remote substrate in this package already checks the hash ON THE
// READ LEG -- ipfsstore.go:323, irohstore.go:328, multistore.go:219 -- and
// HTTPStore, the client `spore send` uses to reach ANY mailbox URL and the one
// internal/relay dials, checked nothing. MEASURED 2026-12-21 on DESKTOP-V52NF2O
// by driving this client against a real store.Server over a real DiskStore:
//
//	client.Put(cid, good)   -> 200
//	the .body file at that address replaced underneath
//	client.Get(cid)         -> err=<nil>, bytes="A COMPLETELY DIFFERENT BODY",
//	                           hashes_to_requested_cid=false
//
// and through the shipped handler, two more of the same class: a body PUT under
// a CID it does not hash to was answered 200 by the server and served back under
// that CID (wrong bytes unfetchable by their own address, fetchable by a lie);
// and a 65,636-byte body came back as 65,537 bytes with err=<nil> because of the
// read cap, so a TRUNCATED answer wore the same shape as a complete one.
//
// T6 in ROADMAP-PRODUCTION.md is the bar: "a body is accepted only if
// sha256(body) == the CID the pointer references. No body is served because it
// looks like the right size or the relay said so." The bytes a store answers
// with go straight to the caller, which then DECRYPTS them -- so accepting on
// arrival is accepting whatever the untrusted party cared to send.
//
// WHY THE CHECK IS ON THE CLIENT AND NOT (ONLY) ON THE SERVER
// ----------------------------------------------------------
// In this bar the server is the party being distrusted. A push-side check proves
// what was STORED, never what is SERVED, and a corrupted file, a swapped object
// or a host answering a different body all arrive through this call. The mailbox
// handler's own /put already verifies (internal/mailbox/http.go); store.Server's
// /body/ PUT still does not, and that half is deliberately NOT changed here --
// it is recorded below as measured-and-open rather than silently left implied.
//
// TRUNCATION AND CORRUPTION ARE NAMED APART, deliberately: they fail the same
// hash test and want opposite remedies (raise the cap versus change the store),
// so the count travels with the verdict instead of both collapsing into one
// word. An arm pins that split, and another pins that a body which DOES hash is
// still served -- refusing everything would satisfy every other arm here and
// destroy the messenger.

import (
	"bytes"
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
)

// PRE_FIX_BLOB is `git rev-parse <commit>:internal/store/httpstore.go` taken
// before this fix. A literal blob sha, never `HEAD~1`: the control must keep
// reading the same bytes however many commits land on top of it.
const preFixBlob = "d0026991f147fd2521e7adc32c2e58e42cd85883"

// liarServer answers every /body/ GET with `lie` regardless of the CID asked
// for, and 200 with it. That is a corrupted object, a swapped file, or a host
// that answers a different body -- all one shape from the client's side.
func liarServer(t *testing.T, lie []byte) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(lie)
	}))
	t.Cleanup(ts.Close)
	return ts
}

// ------------------------------------------------ the guards

func TestServedBodyThatDoesNotHashToItsCIDIsRefused(t *testing.T) {
	good := []byte("the real body for this cid")
	lie := []byte("A COMPLETELY DIFFERENT BODY")
	cid := sha256.Sum256(good)
	if sha256.Sum256(lie) == cid {
		t.Fatal("fixture error: the two bodies collide, so this arm cannot bite")
	}

	cl, err := NewHTTPStore(liarServer(t, lie).URL)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cl.Get(cid)
	if err == nil {
		t.Fatalf("Get accepted a body that does not hash to the cid it asked for: "+
			"bytes=%q. The caller's next move is to decrypt these bytes.", got)
	}
	if !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("refused with %v, want ErrBodyMismatch so a caller can tell a "+
			"substituted body from a missing or expired one", err)
	}
	if len(got) != 0 {
		t.Fatalf("the refused body was ALSO returned (%q); a refusal that hands "+
			"back the bytes is not a refusal", got)
	}
}

func TestTheRefusalNamesBothAddresses(t *testing.T) {
	good := []byte("the real body for this cid")
	lie := []byte("A COMPLETELY DIFFERENT BODY")
	cid := sha256.Sum256(good)
	cl, err := NewHTTPStore(liarServer(t, lie).URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = cl.Get(cid)
	if err == nil {
		t.Fatal("no error")
	}
	msg := err.Error()
	// The wanted and the got prefixes are printed so an operator can see WHICH
	// object arrived without re-running anything; both are 8 hex chars.
	want := hex8(cid)
	got := hex8(sha256.Sum256(lie))
	for _, want := range []string{want, got, "does not hash"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("the refusal does not name %q, so an operator cannot tell "+
				"corruption from a missing body: %q", want, msg)
		}
	}
}

func TestATruncatedBodyIsNamedApartFromACorruptedOne(t *testing.T) {
	// A body past the client's read cap comes back SHORT, which would fail the
	// same hash test. It must not be reported as corruption: the remedy is a
	// bigger limit, not a different store.
	big := bytes.Repeat([]byte("A"), 64<<10+100)
	cid := sha256.Sum256(big)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(big)
	}))
	defer ts.Close()
	cl, err := NewHTTPStore(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = cl.Get(cid)
	if err == nil {
		t.Fatal("a body past the read cap was accepted as complete")
	}
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("refused with %v, want ErrBodyTooLarge -- a truncated answer and "+
			"a corrupted one want opposite remedies", err)
	}
	if errors.Is(err, ErrBodyMismatch) {
		t.Fatal("truncation was ALSO reported as corruption, so one answer carries " +
			"two causes and neither is actionable")
	}
}

func TestARefusalIsNotAWrongAnswer(t *testing.T) {
	// COUNTER-ARM. Refusing everything would satisfy every arm above and break
	// the messenger. A body that does hash must still be served, byte for byte.
	body := []byte("ciphertext bytes")
	cid := sha256.Sum256(body)
	mem := NewMemStore()
	if err := mem.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(mem, time.Hour)
	defer srv.Stop()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cl, err := NewHTTPStore(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cl.Get(cid)
	if err != nil {
		t.Fatalf("a well-addressed body was refused: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("served %q, want %q", got, body)
	}
}

func TestAMissingBodyIsStillNotFoundAndStillExpired(t *testing.T) {
	// The new refusal must not swallow the two states that already had their own
	// meaning: absent and burned.
	mem := NewMemStore()
	srv := NewServer(mem, time.Hour)
	defer srv.Stop()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cl, err := NewHTTPStore(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Get(sha256.Sum256([]byte("never stored"))); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent body gave %v, want ErrNotFound", err)
	}
	dead := []byte("burned body")
	deadCID := sha256.Sum256(dead)
	if err := mem.Put(deadCID, dead, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Get(deadCID); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired body gave %v, want ErrExpired", err)
	}
}

// ---------------------------------------- the negative control

// TestNegativeControlThePreFixClientAcceptsWrongBytes proves the guard above is
// load-bearing rather than vacuous, by running it against the PRE-FIX source.
//
// The pre-fix client is materialised with `go test -overlay`, so nothing is
// written into the repository while the control runs -- the same idiom
// internal/channel/pollcost_test.go uses. Only httpstore.go is overlaid: it
// declares no symbol the test file names, so this cannot die of a build error
// instead of a failure.
func TestNegativeControlThePreFixClientAcceptsWrongBytes(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go toolchain on PATH, cannot run the by-value control")
	}
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := exec.Command("git", "-C", moduleRoot, "cat-file", "blob", preFixBlob).Output()
	if err != nil {
		t.Skipf("cannot read %s from this checkout: %v", preFixBlob, err)
	}
	src := string(blob)
	if strings.Contains(src, "ErrBodyMismatch") || strings.Contains(src, "sha256") {
		t.Fatalf("the pre-fix blob already verifies the body, so it is not the "+
			"tree this guard was written about: %s", preFixBlob)
	}
	// ...and it IS the real function, so the control reads the right code.
	for _, anchor := range []string{"func (s *HTTPStore) Get(cid [32]byte) ([]byte, error) {",
		"lr := io.LimitReader(resp.Body, int64(maxBody)+1)",
		"return body, nil"} {
		if !strings.Contains(src, anchor) {
			t.Fatalf("the pre-fix blob does not contain %q, so the control is "+
				"reading something other than the read leg", anchor)
		}
	}

	dir := t.TempDir()
	pre := filepath.Join(dir, "httpstore_pre_fix.go")
	if err := os.WriteFile(pre, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	target, err := filepath.Abs(filepath.Join("httpstore.go"))
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{target: pre}})
	if err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("go", "test", "./internal/store/",
		"-run", "^TestServedBodyThatDoesNotHashToItsCIDIsRefused$",
		"-count=1", "-overlay", overlayPath)
	cmd.Dir = moduleRoot
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("the guard PASSED against the pre-fix read leg, which accepts a "+
			"body that does not hash to its cid -- so the guard measures nothing.\n"+
			"output:\n%s", lastLinesOf(out, 12))
	}
	if bytes.Contains(out, []byte("ANCHOR NOT FOUND")) ||
		bytes.Contains(out, []byte("build failed")) ||
		bytes.Contains(out, []byte("cannot find")) {
		t.Fatalf("the control died of a build error instead of the defect, so it "+
			"measured nothing:\n%s", lastLinesOf(out, 12))
	}
}

func hex8(b [32]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 16)
	for i := 0; i < 8; i++ {
		out[i*2] = digits[b[i]>>4]
		out[i*2+1] = digits[b[i]&0xf]
	}
	return string(out)
}

func lastLinesOf(out []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
