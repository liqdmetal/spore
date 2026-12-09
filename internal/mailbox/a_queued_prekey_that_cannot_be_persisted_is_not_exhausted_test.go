package mailbox

// A QUEUE THAT COULD NOT BE DURABLY DECREMENTED IS NOT AN EMPTY QUEUE.
//
// popPrekey hands out one single-use bundle and must persist the shrunken queue
// before the bundle leaves the lock. That write can fail -- a full disk, an
// unrenamable temp file, a directory sitting where the batch file belongs. When
// it does, the bundle is put back so it is not lost, and the pre-fix signature
// had nowhere to say so: it answered `false`, which handlePrekey renders as 404.
//
// MEASURED 2026-12-09 on DESKTOP-V52NF2O by driving the real GET /prekey handler
// in three states:
//
//	A  genuinely exhausted (no batch, no static)    404  "404 page not found"
//	B  3 bundles queued, batch file un-renameable   404  "404 page not found"
//	C  healthy, 2 queued                            200  a bundle
//
// A and B were BYTE-IDENTICAL. A sender told "this mailbox has no prekeys"
// retries forever against a mailbox holding three, and the two states have
// opposite remedies: wait for a refill versus fix the mailbox's storage. That is
// ABSENT-vs-ZERO on the prekey axis -- the same class this package's log pins
// carry, reached through a swallowed error rather than a missing field.
//
// WHAT THIS FILE PINS, AND WHY IT DRIVES HTTP RATHER THAN popPrekey. The fix
// changes popPrekey's arity from two returns to three. A guard that called it
// directly would fail to COMPILE against the pinned pre-fix blob, and a control
// that dies of a build error has measured nothing -- the trap
// an_absent_log_is_not_created_by_a_trim_test.go records. So every arm here
// reads only the HTTP status and the queue length, both of which exist in the
// pre-fix tree with the same names, and the control can fail by VALUE.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/ratchet"
)

// preFixPrekeyPopSHA is a literal BLOB id of internal/mailbox/prekey.go before
// this fix. Read with `git cat-file blob`; never a revision expression, which
// becomes the fix the moment it commits.
const preFixPrekeyPopSHA = "4f5fe52c8b0e27ce7a7fb425304019d70d391911"

// prekeyPopGuardName is the guard the overlay control re-runs by name. It must
// live in THIS file, which the overlay does not touch.
const prekeyPopGuardName = "TestAQueuedPrekeyThatCannotBePersistedIsNotReportedAsExhausted"

// prekeyBatchTestStub replaces prekey_batch_test.go under overlay. That file
// calls popPrekey with three returns after this fix, so leaving it in place
// would make the whole package fail to compile against the two-return pre-fix
// blob and the control would report a build error instead of the defect.
const prekeyBatchTestStub = "package mailbox\n"

// popProbeBundle builds a structurally valid bundle with a unique OPK. Defined
// here rather than reused from prekey_batch_test.go because that file is stubbed
// out under overlay.
func popProbeBundle(opkID uint32) ratchet.SPKBundle {
	var b ratchet.SPKBundle
	b.IKPub[0] = 1
	b.SPKPub[0] = 2
	b.SPKID = 1
	b.SPKSig[0] = 3
	opk := [32]byte{}
	opk[0] = byte(opkID)
	opk[31] = byte(opkID >> 8)
	b.OPKPub = &opk
	b.OPKID = opkID
	b.OPKHash[0] = byte(opkID)
	return b
}

// queuedMailbox returns a mailbox holding n queued bundles whose durable batch
// file CANNOT be renamed into place: a directory sits where the file belongs.
// That is the same shape as a locked file or a full disk, and it is reachable
// without touching permissions.
func queuedMailbox(t *testing.T, n int) (*Mailbox, string) {
	t.Helper()
	dir := t.TempDir()
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	bundles := make([]ratchet.SPKBundle, 0, n)
	for i := 1; i <= n; i++ {
		bundles = append(bundles, popProbeBundle(uint32(i)))
	}
	if err := m.publishPrekeyBatch(bundles); err != nil {
		t.Fatalf("publishPrekeyBatch: %v", err)
	}
	if got := m.PrekeyBatchLen(); got != n {
		t.Fatalf("fixture queued %d bundles, want %d", got, n)
	}
	batchPath := filepath.Join(dir, prekeyBatchFile)
	if err := os.Remove(batchPath); err != nil {
		t.Fatalf("remove batch file: %v", err)
	}
	if err := os.Mkdir(batchPath, 0o700); err != nil {
		t.Fatalf("mkdir over the batch path: %v", err)
	}
	return m, batchPath
}

func getPrekey(t *testing.T, m *Mailbox) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/prekey", nil)
	w := httptest.NewRecorder()
	m.handlePrekey(w, req)
	return w
}

// TestAQueuedPrekeyThatCannotBePersistedIsNotReportedAsExhausted is THE GUARD.
// It runs on the fixed tree, and under overlay on the pinned pre-fix tree where
// it must fail.
func TestAQueuedPrekeyThatCannotBePersistedIsNotReportedAsExhausted(t *testing.T) {
	m, batchPath := queuedMailbox(t, 3)

	w := getPrekey(t, m)

	if w.Code == http.StatusNotFound {
		t.Fatalf("a mailbox holding 3 queued bundles answered 404 Not Found, which "+
			"is byte-identical to a genuinely exhausted mailbox: body=%q",
			w.Body.String())
	}
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: a queue that could not be durably "+
			"decremented is a transient storage failure, not a 404 and not a 200. "+
			"body=%q", w.Code, w.Body.String())
	}
	// The refusal is on a PUBLIC endpoint, so it must not echo the underlying
	// error, which carries a filesystem path.
	if body := w.Body.String(); strings.Contains(body, batchPath) ||
		strings.Contains(body, prekeyBatchFile) {
		t.Fatalf("the refusal names a filesystem path on a public endpoint: %q", body)
	}
	// Nothing was lost: the bundle went back on the queue.
	if got := m.PrekeyBatchLen(); got != 3 {
		t.Fatalf("a failed pop lost bundles: queue = %d, want 3", got)
	}

	// And the queue really is intact, not merely reported so: once the storage
	// problem is gone the SAME mailbox serves a bundle. Without this arm a fix
	// that answered 503 forever would pass.
	if err := os.RemoveAll(batchPath); err != nil {
		t.Fatalf("clear the blocking directory: %v", err)
	}
	w2 := getPrekey(t, m)
	if w2.Code != http.StatusOK {
		t.Fatalf("after the storage problem was cleared, status = %d, want 200: "+
			"body=%q", w2.Code, w2.Body.String())
	}
	if got := m.PrekeyBatchLen(); got != 2 {
		t.Fatalf("queue after one bundle was served = %d, want 2", got)
	}
}

// TestAnExhaustedMailboxStillAnswers404 is the CONTROL THE OTHER WAY. A fix that
// answered 503 for everything would satisfy the guard above while destroying the
// one case 404 is for.
func TestAnExhaustedMailboxStillAnswers404(t *testing.T) {
	dir := t.TempDir()
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got := m.PrekeyBatchLen(); got != 0 {
		t.Fatalf("fixture is not exhausted: queue = %d", got)
	}

	w := getPrekey(t, m)

	if w.Code != http.StatusNotFound {
		t.Fatalf("an empty mailbox answered %d, want 404 -- exhaustion is not a "+
			"service error: body=%q", w.Code, w.Body.String())
	}
}

// TestAHealthyPopStillAnswers200AndDecrements pins that the third state did not
// disturb the first: a working pop still serves the FIRST queued bundle and
// still shrinks the queue durably.
func TestAHealthyPopStillAnswers200AndDecrements(t *testing.T) {
	dir := t.TempDir()
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := m.publishPrekeyBatch([]ratchet.SPKBundle{
		popProbeBundle(21), popProbeBundle(22)}); err != nil {
		t.Fatalf("publishPrekeyBatch: %v", err)
	}

	w := getPrekey(t, m)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: body=%q", w.Code, w.Body.String())
	}
	if got := m.PrekeyBatchLen(); got != 1 {
		t.Fatalf("queue = %d, want 1", got)
	}
	var served PrekeyBundle
	if err := json.Unmarshal(w.Body.Bytes(), &served); err != nil {
		t.Fatalf("decode the served bundle: %v", err)
	}
	if served.Bundle.OPKID != 21 {
		t.Fatalf("served OPK id %d, want 21 (the first queued)", served.Bundle.OPKID)
	}
}

// TestThePrekeyPopPinIsAimedAtThePreFixArtifact is the by-value control. It
// reads the pinned blob, proves it carries the pre-fix shape (a two-return pop
// that swallows the write error into `false`), then re-runs THE GUARD against it
// under `go test -overlay`. A guard that passes there is vacuous.
func TestThePrekeyPopPinIsAimedAtThePreFixArtifact(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}
	out, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixPrekeyPopSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixPrekeyPopSHA, err)
	}
	source := string(out)

	// Aimed at the right artifact: the two-return pop, and no 503 anywhere.
	if !strings.Contains(source, "func (m *Mailbox) popPrekey() (ratchet.SPKBundle, bool) {") {
		t.Fatalf("the pinned blob does not carry the two-return pop the control is "+
			"aimed at. blob=%s", preFixPrekeyPopSHA)
	}
	if strings.Contains(source, "StatusServiceUnavailable") {
		t.Fatalf("the pinned blob already answers 503, so it cannot be a negative "+
			"control. blob=%s", preFixPrekeyPopSHA)
	}
	// The guard must COMPILE against this blob, or the control measures a build
	// error. Every symbol it touches has to be present.
	for _, sym := range []string{
		"func (m *Mailbox) publishPrekeyBatch(",
		"func (m *Mailbox) PrekeyBatchLen()",
		"func (m *Mailbox) handlePrekey(",
		"const prekeyBatchFile",
	} {
		if !strings.Contains(source, sym) {
			t.Fatalf("the pinned blob lacks %q, so the guard would not compile "+
				"under overlay and the control would measure nothing. blob=%s",
				sym, preFixPrekeyPopSHA)
		}
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "prekey.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix prekey.go: %v", err)
	}
	batchStub := filepath.Join(work, "prekey_batch_stub.go")
	if err := os.WriteFile(batchStub, []byte(prekeyBatchTestStub), 0o600); err != nil {
		t.Fatalf("write batch-test stub: %v", err)
	}

	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "prekey.go"):            replacement,
			filepath.Join(pkgDir, "prekey_batch_test.go"): batchStub,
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
		"-run", "^"+prekeyPopGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard above is "+
			"vacuous. output:\n%s", text)
	}
	// The control must fail on the guard's OWN assertion. A build error or a
	// missing symbol would make it measure nothing.
	for _, buildErr := range []string{
		"build failed", "cannot use", "undefined:", "too many return values",
		"not enough return values", "[build failed]",
	} {
		if strings.Contains(text, buildErr) {
			t.Fatalf("the control died of a BUILD error (%q), so it measured "+
				"nothing. output:\n%s", buildErr, text)
		}
	}
	if !strings.Contains(text, "FAIL") {
		t.Fatalf("the control failed without a test failure, so it measured "+
			"nothing. output:\n%s", text)
	}
}
