// The mailbox's own pull surface: a body that does not hash to the cid it was
// asked for must not be served, and a wrapped sentinel must still be classified.
//
// THE DEFECT, IN TWO HALVES ON THE SAME THREE LINES
// -------------------------------------------------
// `Mailbox.handleBody` is the leg a recipient actually pulls its ciphertext
// from. It wrote whatever the store returned:
//
//	body, err := m.st.Get(cid)
//	switch err {
//	case nil:
//		_, _ = w.Write(body)
//	case store.ErrNotFound:
//		http.NotFound(w, r)
//
// Half one: no verification. `handlePut` twenty lines above has always checked
// `crypto.CID(body) != cid` (400), and every remote substrate verifies on its
// read leg -- but the local surface a peer pulls from did not. A substrate that
// answers is not a substrate that answered correctly, and a recipient that
// accepts bytes not hashing to the cid it requested is trusting storage to be
// honest about identity, which is the one thing content addressing exists to
// remove.
//
// Half two: `switch err { case store.ErrNotFound: }` compares interface values.
// A substrate that WRAPS the sentinel falls to default and reports a missing
// body as a server fault.
//
// MEASURED 2026-12-06 on DESKTOP-V52NF2O through the real mb.Handler(), with a
// store swapped in that answers whatever it is asked:
//
//	GET /body/C, store holding          status  body            hashes_to_cid
//	the true bytes for C                200     the true body   true
//	a DIFFERENT body under C            200     THE LIE         false
//	fmt.Errorf("%w", ErrNotFound)       500     "substrate: store: not found"
//	ErrExpired (bare)                   410     "expired"       --
//
// WHY 500 AND NOT 404 FOR THE MISMATCH: the pointer exists and the store
// answered, so the fault is ours or the substrate's. The caller's remedy is to
// fetch again or ask another peer, not "this message never existed".
//
// NEGATIVE CONTROL, BY VALUE. The control overlays the pinned pre-fix source
// and requires THE GUARD to fail on its own assertion -- status 200 with the
// lie, no cause header -- proving the guard bites on the behaviour and not on
// a message this fix happened to add.
package mailbox

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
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
	"github.com/liqdmetal/spore/internal/store"
)

// preFixBodyLegSHA is a literal BLOB id of internal/mailbox/http.go before this
// fix -- never a revision expression, which becomes the fix the moment it
// commits. Read with `git cat-file blob`.
const preFixBodyLegSHA = "ff4ab3e63c6345015ad02ebeebfa2c76bf115274"

// bodyLegGuardName is the guard the overlay control re-runs by name.
const bodyLegGuardName = "TestABodyThatDoesNotHashToItsCidIsNotServed"

// answeringStore is a store.Store that answers with whatever it was told to,
// including bytes that do not hash to the cid requested and errors that wrap a
// sentinel. It stands in for a substrate that is wrong -- a diskstore whose
// file was rewritten under the cid, or a remote carrier that returned a
// neighbour's bytes.
type answeringStore struct {
	body []byte
	err  error
}

func (s answeringStore) Put([32]byte, []byte, time.Time) error { return nil }
func (s answeringStore) Get([32]byte) ([]byte, error)          { return s.body, s.err }
func (s answeringStore) Delete([32]byte) error                 { return nil }
func (s answeringStore) Reap(time.Time) int                    { return 0 }
func (s answeringStore) Len() int                              { return 0 }

// bodyLegResult is what one GET /body did. The served bytes are recorded
// because a status code alone is what let this defect through: a 200 carrying
// the wrong ciphertext looks exactly like a 200 carrying the right one.
type bodyLegResult struct {
	status  int
	body    []byte
	cause   string
	hashed  bool
	askedOf [32]byte
}

func driveBody(t *testing.T, m *Mailbox, cid [32]byte) bodyLegResult {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/body/"+hex.EncodeToString(cid[:]), nil)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, req)
	out := bodyLegResult{
		status:  rec.Code,
		body:    rec.Body.Bytes(),
		cause:   rec.Header().Get("X-Spore-Cause"),
		askedOf: cid,
	}
	if crypto.CID(out.body) == cid {
		out.hashed = true
	}
	return out
}

// TestABodyThatDoesNotHashToItsCidIsNotServed is THE GUARD. The store answers
// with a body belonging to a different cid; the surface must refuse it and name
// the cause rather than hand it to a recipient as mail.
func TestABodyThatDoesNotHashToItsCidIsNotServed(t *testing.T) {
	truth := []byte("the ciphertext that belongs under this cid")
	lie := []byte("a different body entirely, planted under the same cid")
	cid := crypto.CID(truth)
	if crypto.CID(lie) == cid {
		t.Fatal("the fixture is broken: the lie hashes to the cid, so it IS the truth")
	}

	m := openMailbox(t)
	m.st = answeringStore{body: lie}

	res := driveBody(t, m, cid)

	if res.status != http.StatusInternalServerError {
		t.Fatalf("a body that does not hash to its cid was answered %d, not 500; "+
			"the recipient would take a stranger's ciphertext as its mail", res.status)
	}
	if res.hashed {
		t.Fatalf("the handler served bytes that hash to the cid after all, so this "+
			"arm did not exercise the mismatch: body=%q", res.body)
	}
	if res.body != nil && bytes.Contains(res.body, lie) {
		t.Fatalf("the lie was written into the response body as well: %q", res.body)
	}
	if res.cause != "body-mismatch" {
		t.Fatalf("a bare 500 cannot tell a hash mismatch from a store fault and the "+
			"two have different remedies; X-Spore-Cause is %q", res.cause)
	}
}

// TestAWrappedNotFoundIsStillNotFound — the classification must survive a
// substrate that wraps its sentinel, which is the ordinary way a Go store
// reports provenance ("substrate: store: not found").
func TestAWrappedNotFoundIsStillNotFound(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"bare ErrNotFound", store.ErrNotFound, http.StatusNotFound},
		{"wrapped ErrNotFound", fmt.Errorf("substrate: %w", store.ErrNotFound), http.StatusNotFound},
		{"wrapped again", fmt.Errorf("peer a: %w", fmt.Errorf("substrate: %w", store.ErrNotFound)), http.StatusNotFound},
		{"bare ErrExpired", store.ErrExpired, http.StatusGone},
		{"wrapped ErrExpired", fmt.Errorf("carrier: %w", store.ErrExpired), http.StatusGone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := openMailbox(t)
			m.st = answeringStore{err: tc.err}
			res := driveBody(t, m, crypto.CID([]byte("whatever")))
			if res.status != tc.want {
				t.Fatalf("Get returned %v and the surface answered %d, want %d; "+
					"a wrapped sentinel is not a different condition", tc.err, res.status, tc.want)
			}
		})
	}
}

// ------------------------------------------------------------------ controls --

// TestATrueBodyIsStillServed — CONTROL. The verification must not narrow what
// the surface returns: an honest substrate still delivers mail.
func TestATrueBodyIsStillServed(t *testing.T) {
	truth := []byte("the ciphertext that belongs under this cid")
	cid := crypto.CID(truth)
	m := openMailbox(t)
	m.st = answeringStore{body: truth}

	res := driveBody(t, m, cid)
	if res.status != http.StatusOK {
		t.Fatalf("an honest substrate was answered %d, not 200", res.status)
	}
	if !bytes.Equal(res.body, truth) {
		t.Fatalf("the served body differs from the stored one: %q", res.body)
	}
	if res.cause != "" {
		t.Fatalf("a clean read must not carry a cause header, got %q", res.cause)
	}
}

// TestAnUnclassifiableStoreFaultStaysAServerError — CONTROL for the other arm
// of the switch: a fault that is neither sentinel must not be turned into a
// 404. "I could not read it" and "it is not there" have opposite remedies.
func TestAnUnclassifiableStoreFaultStaysAServerError(t *testing.T) {
	m := openMailbox(t)
	m.st = answeringStore{err: fmt.Errorf("disk on fire")}
	res := driveBody(t, m, crypto.CID([]byte("x")))
	if res.status != http.StatusInternalServerError {
		t.Fatalf("an unclassifiable store fault was answered %d, not 500", res.status)
	}
	if res.cause == "body-mismatch" {
		t.Fatal("a store fault must not be labelled a body mismatch: the store never returned bytes")
	}
}

// TestThePreFixBodyLegServedTheLie is the NEGATIVE CONTROL. It drives the
// pinned pre-fix source through `go test -overlay` and requires THE GUARD to
// fail on its own assertion.
func TestThePreFixBodyLegServedTheLie(t *testing.T) {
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
		preFixBodyLegSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixBodyLegSHA, err)
	}
	source := string(out)
	// The pin must be aimed at the artifact it claims. The pre-fix shape is a
	// bare write with no verification, and an identity switch rather than
	// errors.Is; both must be present in the pinned blob and gone from the
	// tree, or this control measures the wrong file.
	if !strings.Contains(source, "case nil:\n\t\t\t_, _ = w.Write(body)") {
		t.Fatalf("the pinned blob lacks the pre-fix unverified write; the pin is "+
			"aimed at the wrong artifact. blob=%s", preFixBodyLegSHA)
	}
	if strings.Contains(source, "body-mismatch") {
		t.Fatalf("the pinned blob already carries the fix, so it cannot be a "+
			"negative control. blob=%s", preFixBodyLegSHA)
	}
	if strings.Contains(source, "errors.Is(err, store.ErrNotFound)") {
		t.Fatalf("the pinned blob already classifies by errors.Is; it postdates "+
			"this fix. blob=%s", preFixBodyLegSHA)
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
		"-run", "^"+bodyLegGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard above is "+
			"vacuous. output:\n%s", text)
	}
	if !strings.Contains(text, "answered 200, not 500") {
		t.Fatalf("the control failed, but not on the guard's own assertion -- so it "+
			"measured a build error rather than the defect. output:\n%s", text)
	}
}
