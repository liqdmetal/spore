package notify

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The arrival-notification outbox is a SECOND on-disk record of a delivery, and
// P0-5 says anything message-related this product persists either has a
// retention policy the user controls or this is not a compostable messenger.
// The policy exists. What did not exist was any way for an operator to learn it
// had fired.
//
// MEASURED 2026-12-05 by driving the real Outbox past its bound with a provider
// that always fails (the only state in which events stay queued):
//
//	before restart   pending=10 droppedCap=15 droppedAge=0
//	after  restart   pending=10 droppedCap=0  droppedAge=0
//
// The queue file holds only LIVE events, so the rewrite that applied the bound
// took the evidence with it: 15 alerts were destroyed and the next process
// reported that nothing had ever been destroyed. That is the same
// absent-reads-as-zero mistake pruneLocked already refuses for an unstamped
// `Received`, applied to its own output.
//
// These arms hold no reference to any symbol the fix added, so the SAME file
// compiles against the pinned pre-fix blob. That is what lets the control below
// fail BY VALUE instead of by absence.

// restartProbe pushes 25 alerts through an outbox capped at 10, closes it, and
// reopens it. It returns the counters from each process lifetime.
func restartProbe(t *testing.T, path string) (before, after RetentionStats) {
	t.Helper()
	d, err := New(Options{WebhookURL: "http://127.0.0.1:1/hook"})
	if err != nil {
		t.Fatalf("dispatcher: %v", err)
	}
	o, err := NewOutbox(path, d, time.Hour)
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	if err := o.SetRetention(Retention{MaxPending: 10, MaxAge: DefaultMaxAge}); err != nil {
		t.Fatalf("SetRetention: %v", err)
	}
	for i := 0; i < 25; i++ {
		e := Event{TxID: "restart-" + decimal(i), Subject: "Spore private message pending",
			Received: time.Now()}
		if err := o.Enqueue(e); err != nil {
			t.Fatalf("Enqueue %d: %v", i, err)
		}
	}
	before = o.RetentionStats()
	if err := o.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	o2, err := NewOutbox(path, d, time.Hour)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = o2.Close() })
	return before, o2.RetentionStats()
}

func decimal(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// TestRetentionCountersSurviveRestartByValue is the arm the control drives.
// Its name is stable because the overlay subprocess targets it.
func TestRetentionCountersSurviveRestartByValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "alice.jsonl")
	before, after := restartProbe(t, path)

	// COUNTER-FACT first: without this, a tree that drops nothing at all would
	// satisfy the survival arm trivially and the arm would prove nothing.
	if before.DroppedCap != 15 {
		t.Fatalf("this run dropped %d alert(s) on the cap, want 15: the fixture "+
			"must actually destroy something for the arm below to mean anything",
			before.DroppedCap)
	}
	if after.Pending != 10 {
		t.Fatalf("Pending after restart = %d, want 10", after.Pending)
	}
	if after.DroppedCap != before.DroppedCap {
		t.Fatalf("DroppedCap = %d after restart, want %d: the alerts are gone from "+
			"the queue, so a counter that resets to 0 tells an operator nothing was "+
			"ever destroyed when %d were", after.DroppedCap, before.DroppedCap,
			before.DroppedCap)
	}
	if after.DroppedAge != before.DroppedAge {
		t.Fatalf("DroppedAge = %d after restart, want %d", after.DroppedAge,
			before.DroppedAge)
	}
}

// TestNoSidecarMeansNothingWasDropped pins the deliberate reading of a MISSING
// sidecar as a genuine zero, so the fix cannot be "tightened" into treating
// every fresh queue as unmeasured and reporting nothing forever.
func TestNoSidecarMeansNothingWasDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "bob.jsonl")
	d, err := New(Options{WebhookURL: "http://127.0.0.1:1/hook"})
	if err != nil {
		t.Fatalf("dispatcher: %v", err)
	}
	o, err := NewOutbox(path, d, time.Hour)
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	t.Cleanup(func() { _ = o.Close() })
	if err := o.Enqueue(Event{TxID: "one", Subject: "s", Received: time.Now()}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if st := o.RetentionStats(); st.DroppedCap != 0 || st.DroppedAge != 0 {
		t.Fatalf("a queue that dropped nothing reports %+v, want zeroes", st)
	}
	// Nothing was dropped, so nothing may be persisted: the sidecar is written
	// the first time something is destroyed, and its absence is information.
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), "bob.jsonl.retention.json")); !os.IsNotExist(err) {
		t.Fatalf("a sidecar exists for a queue that dropped nothing (err=%v)", err)
	}
}

// TestCorruptSidecarIsRefusedNotReadAsZero keeps the sidecar's own contract the
// same as the queue's: unparseable is unmeasured, and unmeasured must not
// publish a clean zero. Refusing beats silently reporting "nothing destroyed".
func TestCorruptSidecarIsRefusedNotReadAsZero(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "outbox", "carol.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	sidecar := path + ".retention.json"
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sidecar, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Options{WebhookURL: "http://127.0.0.1:1/hook"})
	if err != nil {
		t.Fatalf("dispatcher: %v", err)
	}
	o, err := NewOutbox(path, d, time.Hour)
	if err == nil {
		_ = o.Close()
		t.Fatal("NewOutbox accepted a corrupt retention sidecar and would have " +
			"published 0 dropped alerts")
	}
	if !strings.Contains(err.Error(), "retention counters") {
		t.Fatalf("refusal does not name the cause: %v", err)
	}
}

// ---------------------------------------------------------------------------
// NEGATIVE CONTROL
//
// This change ADDS a fact to the persisted state; it does not repair a wrong
// predicate, so no assertion can be flipped to make the pre-fix tree fail by
// value in the usual way. The control therefore runs the SAME arm above against
// the PINNED pre-fix blob, using `go test -overlay` to swap outbox.go only.
// The arm is written without any symbol the fix added, so it compiles on both
// trees and fails on the pre-fix one BY VALUE.
// ---------------------------------------------------------------------------

// prefixOutboxBlob is a literal sha, never `HEAD:` -- the file under test is the
// thing being pinned, so `HEAD:` would become the fix the moment it lands.
const prefixOutboxBlob = "b1154a173a475b176a0fb5d537735c06cd68eb9d"

func TestPrefixOutboxResetsTheDroppedCountByValue(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not available")
	}
	repo := repoRoot(t)
	blobPath := filepath.Join(t.TempDir(), "prefix_outbox.go")
	raw := exec.Command("git", "cat-file", "-p", prefixOutboxBlob)
	raw.Dir = repo
	out, err := raw.Output()
	if err != nil {
		t.Fatalf("git cat-file %s: %v", prefixOutboxBlob, err)
	}
	// A pin that quietly acquired the fix would make this control vacuous.
	if strings.Contains(string(out), "retentionPath") ||
		strings.Contains(string(out), "writeRetentionCounts") {
		t.Fatalf("the pinned blob %s already carries the fix; the control would "+
			"be vacuous. Re-pin a genuinely pre-fix commit.", prefixOutboxBlob)
	}
	if err := os.WriteFile(blobPath, out, 0o644); err != nil {
		t.Fatal(err)
	}

	pkgDir := filepath.Join(repo, "internal", "notify")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "outbox.go"): blobPath,
		},
	}
	overlayPath := filepath.Join(t.TempDir(), "overlay.json")
	ov, err := json.Marshal(overlay)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overlayPath, ov, 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("go", "test", "-count=1",
		"-run", "^TestRetentionCountersSurviveRestartByValue$",
		"-overlay", overlayPath, "./internal/notify/")
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	got, _ := cmd.CombinedOutput()
	text := string(got)

	// The control must FAIL, and it must fail on the counter, not on a compile
	// error or a missing symbol -- a failure by absence proves nothing.
	if strings.Contains(text, "[build failed]") || strings.Contains(text, "undefined:") {
		t.Fatalf("control failed to COMPILE against the pre-fix tree, so it "+
			"measured nothing:\n%s", text)
	}
	if !strings.Contains(text, "FAIL") {
		t.Fatalf("the pinned pre-fix tree PASSED the survival arm, so the arm is "+
			"vacuous:\n%s", text)
	}
	if !strings.Contains(text, "DroppedCap = 0 after restart, want 15") {
		t.Fatalf("control failed but not by value on the counter:\n%s", text)
	}
}

// repoRoot walks up to the module root so the control can address the package
// regardless of which directory `go test` was started from.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod found above the test directory")
		}
		dir = parent
	}
}
