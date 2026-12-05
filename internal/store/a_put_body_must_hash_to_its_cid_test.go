package store

// A STORE SERVER THAT ACCEPTS A BODY UNDER AN ADDRESS IT DOES NOT HASH TO IS
// NOT A CONTENT-ADDRESSED STORE, and internal/store/httpserver.go did exactly
// that on its WRITING leg while its own client refused the same lie on the read
// leg (371e593).
//
// MEASURED 2026-12-21 on DESKTOP-V52NF2O, driving the real Server.Handler over a
// MemStore, before the fix at HEAD 371e593:
//
//	PUT wrong body under a fresh cid -> 200
//	GET that cid                     -> 200, 27 bytes, "A COMPLETELY DIFFERENT BODY"
//	hashes to the requested cid?     -> false
//
// The mailbox's own /put has checked `crypto.CID(body) != cid` since it existed
// (internal/mailbox/http.go). store.Server -- the handler `spore daemon` puts on
// the listen address (cmd/spore/main.go:367) -- had no hash check and did not
// import crypto at all.
//
// WHY IT MATTERS MORE HERE THAN ANYWHERE: this store is the off-chain body store
// standing in for the DHT. The CID is the retrieval key AND the on-chain
// commitment, so nothing downstream re-derives the address. A sender who plants
// the wrong bytes gets a 200, and the recipient's pointer later resolves to
// bytes the sender never committed to -- with no error anywhere in the path.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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

// preFixPutBlob is internal/store/httpserver.go at HEAD 371e593, before this
// fix. Pinned as a literal blob sha, never as HEAD~1: a revision expression
// moves, and the control would then be measuring a different file.
const preFixPutBlob = "c236655b6a42b2e835497e6a3542cfe10eaf34a9"

// storeServerHarness is a real Server over a MemStore, torn down with the test.
func storeServerHarness(t *testing.T) (http.Handler, func()) {
	t.Helper()
	st := NewMemStore()
	srv := NewServer(st, time.Hour)
	return srv.Handler(), srv.Stop
}

func putBody(h http.Handler, cid [32]byte, body []byte, deadline string,
) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/body/%x", cid[:]),
		bytes.NewReader(body))
	if deadline != "" {
		req.Header.Set("X-Burn-Deadline", deadline)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func getBody(h http.Handler, cid [32]byte) (int, []byte) {
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/body/%x", cid[:]), nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	got, _ := io.ReadAll(w.Body)
	return w.Code, got
}

func TestAPutBodyMustHashToTheCIDItIsStoredUnder(t *testing.T) {
	h, stop := storeServerHarness(t)
	defer stop()

	expected := []byte("the body the recipient's pointer will reference")
	cid := crypto.CID(expected)
	wrong := []byte("A COMPLETELY DIFFERENT BODY")

	w := putBody(h, cid, wrong, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PUT of a body that does not hash to its cid returned %d, want 400; "+
			"a store that keeps it serves bytes at an address they do not own",
			w.Code)
	}

	// THE REFUSAL MUST HAVE STORED NOTHING. A 400 that writes anyway is worse
	// than a 200, because it looks honest.
	code, got := getBody(h, cid)
	if code != http.StatusNotFound {
		t.Fatalf("after refusing the PUT, GET of that cid returned %d (%q), want 404; "+
			"the refused body was stored anyway", code, string(got))
	}
}

func TestARefusedPutLeavesAnExistingGoodBodyIntact(t *testing.T) {
	h, stop := storeServerHarness(t)
	defer stop()

	good := []byte("the real body")
	cid := crypto.CID(good)

	if w := putBody(h, cid, good, ""); w.Code != http.StatusOK {
		t.Fatalf("PUT of the correct body returned %d, want 200", w.Code)
	}
	// A sender cannot overwrite a good body by lying about its address.
	if w := putBody(h, cid, []byte("impostor"), ""); w.Code != http.StatusBadRequest {
		t.Fatalf("overwrite attempt returned %d, want 400", w.Code)
	}
	code, got := getBody(h, cid)
	if code != http.StatusOK || !bytes.Equal(got, good) {
		t.Fatalf("after the refused overwrite, GET returned %d (%q), want 200 with the "+
			"original body; a cid whose bytes can be replaced is not an address",
			code, string(got))
	}
}

func TestTheRefusalNamesTheAddressRatherThanTheServer(t *testing.T) {
	h, stop := storeServerHarness(t)
	defer stop()

	cid := crypto.CID([]byte("expected"))
	w := putBody(h, cid, []byte("actual"), "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d", w.Code)
	}
	msg := strings.ToLower(w.Body.String())
	if !strings.Contains(msg, "sha256") || !strings.Contains(msg, "cid") {
		t.Fatalf("the refusal does not name the mismatch (%q); a bare 400 sends an "+
			"operator looking for a server fault when the client chose both the "+
			"body and the address", w.Body.String())
	}
}

func TestAValidatedPutStillKeepsItsRetentionRequest(t *testing.T) {
	// THE FIX MUST NOT SWALLOW THE NEIGHBOURING PATH. The unreadable-retention
	// refusal and the CID refusal sit four lines apart in the same handler.
	h, stop := storeServerHarness(t)
	defer stop()

	body := []byte("a body with a retention request")
	cid := crypto.CID(body)

	if w := putBody(h, cid, body, "not-a-number"); w.Code != http.StatusBadRequest {
		t.Fatalf("an unreadable X-Burn-Deadline returned %d, want 400; this check "+
			"must not have displaced the retention refusal", w.Code)
	}
	if w := putBody(h, cid, body, ""); w.Code != http.StatusOK {
		t.Fatalf("the same body with no deadline returned %d, want 200; the "+
			"integrity check must not refuse an honest write", w.Code)
	}
	if code, got := getBody(h, cid); code != http.StatusOK || !bytes.Equal(got, body) {
		t.Fatalf("the honest body did not round-trip: %d %q", code, string(got))
	}
}

// TestControlThePrefixServerStoredAWrongBodyByValue is the mandatory negative
// control. It overlays the PRE-FIX handler source onto httpserver.go and runs
// this file's own primary arm against it, demanding a FAILURE -- so this pin
// fails if the defect never existed, and fails if the blob is not the handler
// under test.
//
// The overlay, rather than exec'ing the pre-fix source directly, because the
// subject here is the HANDLER the daemon wires, and the only way to run that
// handler is through the package that defines Server.
func TestControlThePrefixServerStoredAWrongBodyByValue(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go toolchain on PATH, cannot run the by-value control")
	}
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := exec.Command("git", "-C", moduleRoot, "cat-file", "blob",
		preFixPutBlob).Output()
	if err != nil {
		t.Skipf("cannot read %s from this checkout: %v", preFixPutBlob, err)
	}
	src := string(blob)

	// THE BLOB MUST BE THE PRE-FIX FILE, not some other revision: it must lack
	// the check, and it must still contain the handler that had the hole.
	if strings.Contains(src, "crypto.CID(body)") ||
		strings.Contains(src, "body sha256 != cid") {
		t.Fatalf("the pinned blob already verifies the PUT body, so it is not the "+
			"tree this guard was written about: %s", preFixPutBlob)
	}
	for _, anchor := range []string{
		"func (s *Server) Handler() http.Handler {",
		"lr := io.LimitReader(r.Body, int64(maxBody)+1)",
		"w.WriteHeader(http.StatusOK)",
	} {
		if !strings.Contains(src, anchor) {
			t.Fatalf("the pinned blob does not contain %q, so the control is reading "+
				"something other than the store's own write path", anchor)
		}
	}

	dir := t.TempDir()
	pre := filepath.Join(dir, "httpserver_pre_fix.go")
	if err := os.WriteFile(pre, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	target, err := filepath.Abs(filepath.Join("httpserver.go"))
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
		"-run", "^TestAPutBodyMustHashToTheCIDItIsStoredUnder$",
		"-count=1", "-overlay", overlayPath)
	cmd.Dir = moduleRoot
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("the guard PASSED against the pre-fix write leg, which stores a body "+
			"under a cid it does not hash to -- so the guard measures nothing.\noutput:\n%s",
			lastLinesOf(out, 12))
	}
	if bytes.Contains(out, []byte("build failed")) ||
		bytes.Contains(out, []byte("cannot find")) ||
		bytes.Contains(out, []byte("undefined:")) {
		t.Fatalf("the control died of a build error instead of the defect, so it "+
			"measured nothing:\n%s", lastLinesOf(out, 12))
	}
}
