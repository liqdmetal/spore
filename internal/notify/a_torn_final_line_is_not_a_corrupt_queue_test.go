package notify

// A CRASH MID-APPEND MADE EVERY QUEUED ALERT UNREACHABLE, NOT JUST THE TORN ONE.
//
// `readEvents` returned on the FIRST unmarshal failure, so a partial final line
// -- what a kill or a crash between the append and the flush leaves behind --
// made `NewOutbox` refuse to open the queue at all. Every good event ahead of
// the fragment was then undeliverable and unprunable: alive on disk, invisible
// to the product, for ever.
//
// MEASURED 2026-12-07 on DESKTOP-V52NF2O: a queue holding two enqueued events
// (174 bytes) plus a 19-byte partial append (`{"txid":"partial`, no newline)
// made NewOutbox return
//
//	notify outbox: corrupt queue: unexpected end of JSON input
//
// so both recoverable alerts were stranded by one torn line. A file whose ONLY
// line was a fragment refused identically.
//
// THE TOLERANCE IS NARROW ON PURPOSE, so a genuinely corrupt queue cannot pass
// as a crash -- that half is what keeps the fix from being a blanket "ignore
// parse errors":
//
//	the tolerable line must be the LAST one, AND the file must not end in '\n'.
//
// Every append this package writes ends with '\n', so a malformed line that its
// own newline terminates, or that is followed by more data, was not a torn
// append and is still refused. Both refusals are pinned below; a fix that
// skipped bad lines unconditionally would pass the recovery arms while deleting
// the protection this file exists for.
//
// THE TOLERATED FRAGMENT IS COUNTED. One alert is gone and the opener must not
// render that as a clean queue, so the count is published as
// RetentionStats.TruncatedTail.
//
// THIS FILE MUST COMPILE AGAINST THE PINNED PRE-FIX BLOB, which is why the
// count is read through `reflect.FieldByName` rather than as a struct field:
// the overlay control below replaces outbox.go with the pre-fix source, and a
// direct reference to `TruncatedTail` would turn that control into a build
// failure -- a control that dies of a compile error has measured nothing.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// tornTailSHA is `git rev-parse HEAD:internal/notify/outbox.go` at the commit
// this fix was written against.
const tornTailSHA = "e6f8d66a30353e303863f0b2604f55f97b9d4c88"

// newTestOutbox opens a queue over path with a dispatcher that cannot deliver.
// An unreachable webhook is the state in which events STAY queued, which is the
// only state this defect is visible in.
func newTestOutbox(t *testing.T, path string) (*Outbox, error) {
	t.Helper()
	d, err := New(Options{WebhookURL: "http://127.0.0.1:1/hook"})
	if err != nil {
		t.Fatalf("dispatcher: %v", err)
	}
	return NewOutbox(path, d, time.Second)
}

// queueWithTornTail writes two good events and then a partial append, exactly
// what a crash mid-write leaves, and returns the path.
func queueWithTornTail(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "u.jsonl")
	o, err := newTestOutbox(t, path)
	if err != nil {
		t.Fatalf("fresh queue: %v", err)
	}
	for _, id := range []string{"good-1", "good-2"} {
		if err := o.Enqueue(Event{TxID: id, Subject: "arrived", Received: time.Now()}); err != nil {
			t.Fatalf("enqueue %s: %v", id, err)
		}
	}
	_ = o.Close()

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := f.WriteString(`{"txid":"partial`); err != nil {
		t.Fatalf("write fragment: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close append: %v", err)
	}
	return path
}

// truncatedTailCount reads the published count without naming the field, so
// this file compiles against the pre-fix source too. The bool is "the field
// exists at all", which distinguishes a pre-fix build from a zero.
func truncatedTailCount(st RetentionStats) (int, bool) {
	v := reflect.ValueOf(st).FieldByName("TruncatedTail")
	if !v.IsValid() {
		return 0, false
	}
	return int(v.Int()), true
}

// --------------------------------------------------------------- the recovery

func TestATornFinalLineDoesNotStrandTheQueue(t *testing.T) {
	o, err := newTestOutbox(t, queueWithTornTail(t))
	if err != nil {
		t.Fatalf("a torn final line made the whole queue unopenable, so every "+
			"good alert ahead of it is unreachable for ever: %v", err)
	}
	defer o.Close()
	if got := o.RetentionStats().Pending; got != 2 {
		t.Fatalf("opened with %d pending events, want the 2 that were good", got)
	}
}

func TestTheTornTailIsCountedAndNotSilent(t *testing.T) {
	o, err := newTestOutbox(t, queueWithTornTail(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer o.Close()
	got, exists := truncatedTailCount(o.RetentionStats())
	if !exists {
		t.Fatalf("the torn fragment was tolerated but the count is not " +
			"published, so a crash renders as a clean queue")
	}
	if got != 1 {
		t.Fatalf("TruncatedTail = %d, want 1: exactly one line was torn", got)
	}
}

func TestAFileThatIsOnlyAFragmentOpensAsAnEmptyQueue(t *testing.T) {
	// Nothing was ever delivered, so there is nothing to strand -- but the open
	// must not fail either, and the fragment must still be counted.
	path := filepath.Join(t.TempDir(), "only.jsonl")
	if err := os.WriteFile(path, []byte(`{"txid":"ab`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	o, err := newTestOutbox(t, path)
	if err != nil {
		t.Fatalf("a fragment-only queue refused to open: %v", err)
	}
	defer o.Close()
	st := o.RetentionStats()
	if st.Pending != 0 {
		t.Fatalf("Pending = %d, want 0: a fragment is not an event", st.Pending)
	}
	if got, _ := truncatedTailCount(st); got != 1 {
		t.Fatalf("TruncatedTail = %d, want 1", got)
	}
}

// ------------------------------------------------------- the refusals return

func TestAMalformedLineFollowedByDataIsStillRefused(t *testing.T) {
	// A fragment in the MIDDLE means the write did complete and the bytes are
	// wrong -- not a torn append. Skipping it would silently drop an alert and
	// hide real corruption behind the crash story.
	path := filepath.Join(t.TempDir(), "mid.jsonl")
	content := `{"txid":"good-1","subject":"s"` + "\n" +
		`{"txid":"good-2","subject":"s"}` + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if o, err := newTestOutbox(t, path); err == nil {
		o.Close()
		t.Fatalf("a malformed line followed by more data was tolerated; the " +
			"crash story now hides real corruption")
	} else if !strings.Contains(err.Error(), "corrupt queue") {
		t.Fatalf("refused for the wrong reason: %v", err)
	}
}

func TestAMalformedLineItsOwnNewlineTerminatesIsStillRefused(t *testing.T) {
	// The file ENDS with '\n', so the bad line was not a torn append: the
	// writer finished it and wrote something that is not an event.
	path := filepath.Join(t.TempDir(), "terminated.jsonl")
	content := `{"txid":"good-1","subject":"s"}` + "\n" + `{"txid":"partial` + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if o, err := newTestOutbox(t, path); err == nil {
		o.Close()
		t.Fatalf("a newline-terminated malformed line was tolerated, so the " +
			"narrow rule is not actually narrow")
	}
}

func TestACleanQueueReportsNoTornTail(t *testing.T) {
	// The control for the count itself: a zero must mean MEASURED NONE.
	path := filepath.Join(t.TempDir(), "clean.jsonl")
	o, err := newTestOutbox(t, path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := o.Enqueue(Event{TxID: "good-1", Subject: "s", Received: time.Now()}); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	_ = o.Close()

	o2, err := newTestOutbox(t, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer o2.Close()
	if got, _ := truncatedTailCount(o2.RetentionStats()); got != 0 {
		t.Fatalf("TruncatedTail = %d on an intact queue, want 0", got)
	}
}

// ------------------------------------------------- NEGATIVE CONTROL, by value

// TestTheTornTailRecoveryFailsOnThePinnedPreFixTree proves the guard above is
// load-bearing: the same drive, run against the pinned pre-fix blob through
// `go test -overlay`, must go red.
func TestTheTornTailRecoveryFailsOnThePinnedPreFixTree(t *testing.T) {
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
	preFix, err := exec.Command("git", "-C", root, "cat-file", "blob", tornTailSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", tornTailSHA, err)
	}
	// THE CONTROL'S SUBJECT MUST BE THE PRE-FIX TREE.
	if !strings.Contains(string(preFix), "func readEvents(path string) ([]Event, error) {") {
		t.Fatalf("the pinned blob does not carry the pre-fix readEvents "+
			"signature, so it is not the same file: %s", tornTailSHA[:12])
	}
	if strings.Contains(string(preFix), "truncatedTail") {
		t.Fatalf("the pinned blob already carries this fix, so the control "+
			"measures the repaired tree and proves nothing: %s", tornTailSHA[:12])
	}

	work := t.TempDir()
	dest := filepath.Join(work, "outbox_pre.go")
	if err := os.WriteFile(dest, preFix, 0o600); err != nil {
		t.Fatalf("write pinned outbox.go: %v", err)
	}
	replace := map[string]string{
		filepath.Join(root, "internal", "notify", "outbox.go"): dest,
	}
	blob, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/notify/", "-count=1",
		"-run", "^TestATornFinalLineDoesNotStrandTheQueue$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	out := string(combined)

	if strings.Contains(out, "no tests to run") && runErr == nil {
		t.Fatalf("the overlay selected no test, so this control measured "+
			"nothing:\n%s", out)
	}
	// A build failure is not a control either.
	for _, broken := range []string{"[build failed]", "cannot find package",
		"syntax error", "undefined:"} {
		if strings.Contains(out, broken) {
			t.Fatalf("the control died of a build problem (%q), so it measured "+
				"nothing:\n%s", broken, out)
		}
	}
	if runErr == nil {
		t.Fatalf("the torn-tail guard PASSED on the pinned pre-fix tree, so it "+
			"does not bound the defect it names:\n%s", out)
	}
	if !strings.Contains(out, "unopenable") {
		t.Fatalf("the control failed, but not on the assertion this guard "+
			"exists for:\n%s", out)
	}
}
