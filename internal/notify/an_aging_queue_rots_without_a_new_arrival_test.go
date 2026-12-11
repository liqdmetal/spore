package notify

// P0-5: "the 'messages rot' claim must be true, including the things you write
// to disk for convenience. ... If you ship a feature that persists anything
// message-related, it either has a retention policy the user controls or it is
// not a compostable messenger."
//
// MEASURED 2026-12-11 at fa18e1f by driving the real Outbox with a provider that
// always fails -- the only state in which an event stays queued rather than
// being drained on arrival -- and a MaxAge of 40ms:
//
//      t=0        lines=1
//      t=400ms    lines=1        (MaxAge=40ms, elapsed 10x)
//
// The alert was still on disk after ten times its own MaxAge. The reason is not
// that the prune is wrong; it is where the prune is CALLED FROM. pruneLocked ran
// only from SetRetention, NewOutbox and Enqueue, and every one of those is
// driven by an ARRIVAL or a policy change. A mailbox nobody messages again,
// whose provider is down, receives neither, so its queue file and the alerts in
// it stay forever while RetentionStats keeps announcing a MaxAge. An announced
// retention that nothing enforces is the same defect shape as a counter that
// reads zero because nobody measured it.
//
// The drain tick the retry worker already runs is the only clock this object
// has, so the prune hangs off that -- and it runs BEFORE the delivery attempt,
// because an expired alert must not be handed to the provider on its way out.
// The failing dispatcher in the arm below is load-bearing for exactly that: if
// the code sent first and returned on the send error, the age prune would never
// be reached and the queue would stay at one line.
//
// NEGATIVE CONTROL is BY VALUE on the pinned PRE-FIX blob, never `HEAD:`: the
// moment this commits, `HEAD:` becomes the fix and every guard would assert the
// defect's absence as its presence. The arms below reference no symbol the fix
// added, so this same file compiles against the old source and fails there on
// the on-disk line count rather than on a missing name.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// prefixOutboxAgeBlob is the pre-fix `internal/notify/outbox.go`, addressed by
// object id. It must stay a literal: re-pointing this at a revision would make
// the control track the fix instead of the defect.
const prefixOutboxAgeBlob = "6500c311eefbea2aab6a7f40a9ce2318b98e1c3e"

// TestAnAgingQueueRotsWithoutANewArrival is the defect's own arm. Its name is
// stable because the overlay subprocess below targets it by regex.
func TestAnAgingQueueRotsWithoutANewArrival(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox", "aging.jsonl")

	// A provider that always fails, so nothing is delivered and the event stays
	// queued. Retry is short so the worker's own tick is the thing under test.
	o, err := NewOutbox(path, failingDispatcher(t), 20*time.Millisecond)
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	t.Cleanup(func() { _ = o.Close() })

	const maxAge = 60 * time.Millisecond
	if err := o.SetRetention(Retention{MaxPending: 1000, MaxAge: maxAge}); err != nil {
		t.Fatalf("SetRetention: %v", err)
	}
	if err := o.Enqueue(event(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	// COUNTER-FACT FIRST. An empty fixture satisfies every check below without
	// having queued anything, which is the vacuous shape this repository
	// refuses.
	if got := linesOnDisk(t, path); got != 1 {
		t.Fatalf("fixture holds %d line(s), want 1: nothing was ever queued, so "+
			"the arm below would pass without measuring the prune", got)
	}

	// Wait well past MaxAge with NO further Enqueue and no SetRetention: the
	// worker's tick is the only clock available to age this out.
	waited := 3 * time.Second
	deadline := time.Now().Add(waited)
	for time.Now().Before(deadline) {
		if linesOnDisk(t, path) == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	if got := linesOnDisk(t, path); got != 0 {
		t.Fatalf("%d line(s) still on disk after waiting %v with the only queued "+
			"alert's MaxAge at %v and no new arrival to trigger a prune: the "+
			"retention policy is announced in RetentionStats and not enforced on "+
			"the worker's own clock (P0-5)", got, waited, maxAge)
	}

	st := o.RetentionStats()

	// It must be gone for the RIGHT reason. A delivery would also empty the
	// queue and would leave DroppedAge at 0, so this separates "rotted" from
	// "sent".
	if st.DroppedAge != 1 {
		t.Fatalf("DroppedAge = %d, want 1: the alert left the queue but was not "+
			"counted as AGED -- an empty queue and an aged-out queue are the two "+
			"facts this package keeps apart", st.DroppedAge)
	}
	if st.DroppedCap != 0 {
		t.Fatalf("DroppedCap = %d, want 0: nothing here crossed a count bound",
			st.DroppedCap)
	}
	if st.Pending != 0 {
		t.Fatalf("Pending = %d, want 0: memory and disk must agree", st.Pending)
	}
}

// TestControlThePreFixOutboxNeverAgedAQueuedAlert drives the SAME arm against
// the pinned pre-fix source through a Go overlay. It must FAIL there, and it
// must fail on the line count rather than on a compile error -- a control that
// fails by absence proves nothing.
func TestControlThePreFixOutboxNeverAgedAQueuedAlert(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not available")
	}
	repo := repoRoot(t)

	out, err := exec.Command("git", "-C", repo, "cat-file", "-p", prefixOutboxAgeBlob).Output()
	if err != nil {
		t.Fatalf("git cat-file %s: %v", prefixOutboxAgeBlob, err)
	}

	// A pin that quietly acquired the fix would make the whole control vacuous.
	if strings.Contains(string(out), "pruneOnTick") {
		t.Fatalf("the pinned blob %s already carries the fix; the control would "+
			"be vacuous. Re-pin a genuinely pre-fix object.", prefixOutboxAgeBlob)
	}

	blobPath := filepath.Join(t.TempDir(), "prefix_outbox_age.go")
	if err := os.WriteFile(blobPath, out, 0o644); err != nil {
		t.Fatal(err)
	}

	pkgDir := filepath.Join(repo, "internal", "notify")
	overlay := map[string]map[string]string{
		"Replace": {filepath.Join(pkgDir, "outbox.go"): blobPath},
	}
	ov, err := json.Marshal(overlay)
	if err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(t.TempDir(), "overlay.json")
	if err := os.WriteFile(overlayPath, ov, 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("go", "test", "-count=1",
		"-run", "^TestAnAgingQueueRotsWithoutANewArrival$",
		"-overlay", overlayPath, "./internal/notify/")
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	got, _ := cmd.CombinedOutput()
	text := string(got)

	if strings.Contains(text, "[build failed]") || strings.Contains(text, "undefined:") {
		t.Fatalf("the control failed to COMPILE against the pre-fix tree, so it "+
			"measured nothing:\n%s", text)
	}
	if !strings.Contains(text, "FAIL") {
		t.Fatalf("the pinned pre-fix tree PASSED the aging arm, so the arm is "+
			"vacuous:\n%s", text)
	}
	if !strings.Contains(text, "still on disk") {
		t.Fatalf("the control failed, but not by value on the on-disk line "+
			"count:\n%s", text)
	}
}
