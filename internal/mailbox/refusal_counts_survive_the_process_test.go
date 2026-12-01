// A refusal count that lives only in the scanner's MEMORY is thrown away twice:
// it dies with the process, and the surface an operator actually checks runs in
// a DIFFERENT process, so it can never see it.
//
// THE DEFECT, MEASURED at b619ae5 before any change: recordRefusal() counted the
// cause into m.refusals (an in-memory map), RefusalCounts() returned a copy of
// it, and NOTHING in the tree outside the package's own test ever read it. So:
//
//      mailbox run  (process A) refuses an unpinned signer -> {sender_not_pinned:1}
//      mailbox list (process B, same -dir)                 -> "no messages", no cause
//      mailbox run  restarted                              -> {} again
//
// Three shapes of silence for a fact that has ONE cause and ONE remedy (pin that
// signer if you trust them). Bar 5's open half is that pinning ships unarmed;
// once an operator DOES arm it, a refused impostor must not read as an empty
// inbox, and it must not stop being visible when the daemon restarts.
//
// The counts are now durable (refusals.json, 0600, atomic rename) and
// `mailbox list` reports them with the cause NAME, because the remedies differ
// per cause. An unreadable record is stated as UNKNOWN, never as "none refused".
package mailbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/whisper"
)

// refusalMailbox opens a fresh mailbox dir at dir (creating it), so a test can
// close one process's view and open another's over the same bytes.
func refusalMailbox(t *testing.T, dir string) *Mailbox {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "key")
	prev := ""
	if b, err := os.ReadFile(keyPath); err == nil {
		prev = string(b)
	}
	if prev == "" {
		// Write a deterministic 32-byte scalar as hex; Open reads it back.
		const hexd = "0101010101010101010101010101010101010101010101010101010101010101"
		if err := os.WriteFile(keyPath, []byte(hexd), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestARefusalSurvivesTheProcessThatCountedIt is the arm the defect required:
// the count must be readable from a DIFFERENT Mailbox over the same directory,
// which is what `mailbox list` is.
func TestARefusalSurvivesTheProcessThatCountedIt(t *testing.T) {
	dir := t.TempDir()

	scanner := refusalMailbox(t, dir)
	recv, _, unpinned := armedReceiver(t, scanner)
	if _, err := scanner.Deliver(context.Background(), chain.Incoming{Payload: unpinned},
		recv, noFetch(t)); err != nil {
		t.Fatal(err)
	}
	if got := scanner.RefusalCounts()[whisper.RefusalUnpinned]; got != 1 {
		t.Fatalf("precondition: the scanner must have counted the refusal, got %d", got)
	}

	// A SECOND Mailbox over the same dir stands in for `mailbox list`'s own
	// process. It must read the cause, not an empty map.
	lister := refusalMailbox(t, dir)
	counts := lister.RefusalCounts()
	if got := counts[whisper.RefusalUnpinned]; got != 1 {
		t.Fatalf("a second process over the same dir must read the refusal cause, "+
			"got %v (an in-memory-only count is invisible to the surface an "+
			"operator checks)", counts)
	}
	if err := lister.RefusalRecordError(); err != nil {
		t.Fatalf("a readable record must not report an error: %v", err)
	}
}

// TestACleanMailboxHasNoRefusalRecord stops the fix from being satisfied by
// always writing a record: a mailbox that never refused anything must show no
// counts and no error, so "nothing refused" stays decidable.
func TestACleanMailboxHasNoRefusalRecord(t *testing.T) {
	dir := t.TempDir()
	m := refusalMailbox(t, dir)
	if got := m.RefusalCounts(); len(got) != 0 {
		t.Fatalf("a mailbox that refused nothing must report no counts, got %v", got)
	}
	if err := m.RefusalRecordError(); err != nil {
		t.Fatalf("an absent record is not an error, got %v", err)
	}
}

// TestAnUnreadableRefusalRecordIsUnknownNotEmpty is the honesty arm: a corrupt
// record must NOT read as "nothing was refused" -- that is the very collapse the
// durable record exists to undo.
func TestAnUnreadableRefusalRecordIsUnknownNotEmpty(t *testing.T) {
	dir := t.TempDir()
	m := refusalMailbox(t, dir)
	_ = m // create the dir and key
	if err := os.WriteFile(filepath.Join(dir, refusalsFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := refusalMailbox(t, dir)
	if err := broken.RefusalRecordError(); err == nil {
		t.Fatal("a corrupt refusal record must report an error, not an empty map " +
			"that reads as 'nothing was refused'")
	}
}

// TestTheRecordCarriesNoMessageMaterial keeps the durable file honest: it must
// hold cause names and numbers only, never text or key bytes.
func TestTheRecordCarriesNoMessageMaterial(t *testing.T) {
	dir := t.TempDir()
	m := refusalMailbox(t, dir)
	recv, _, unpinned := armedReceiver(t, m)
	if _, err := m.Deliver(context.Background(), chain.Incoming{Payload: unpinned},
		recv, noFetch(t)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, refusalsFile))
	if err != nil {
		t.Fatalf("the durable record must exist after a refusal: %v", err)
	}
	if !strings.Contains(string(raw), string(whisper.RefusalUnpinned)) {
		t.Fatalf("the record must name the cause, got %q", string(raw))
	}
	for _, leak := range []string{"valid envelope", "signer not pinned", "from the pinned"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("the refusal record must hold no message text, found %q in %q",
				leak, string(raw))
		}
	}
}

// TestASecondRefusalAccumulates proves the record is a COUNT, not a flag: two
// refusals of the same cause must read back as 2 across processes.
func TestASecondRefusalAccumulates(t *testing.T) {
	dir := t.TempDir()
	m := refusalMailbox(t, dir)
	recv, _, unpinned := armedReceiver(t, m)
	for i := 0; i < 2; i++ {
		if _, err := m.Deliver(context.Background(), chain.Incoming{Payload: unpinned},
			recv, noFetch(t)); err != nil {
			t.Fatal(err)
		}
	}
	other := refusalMailbox(t, dir)
	if got := other.RefusalCounts()[whisper.RefusalUnpinned]; got != 2 {
		t.Fatalf("two refusals must read back as 2 across processes, got %d", got)
	}
}

// TestThePreFixSourceHadNoDurableRecord is the BY-VALUE control: it reads the
// PRE-FIX blob (57df543f) and requires that it contains no durable-record
// machinery at all. Stashing cannot answer this question -- the pre-fix module
// has no refusalsFile constant, so a stash control would fail on an undefined
// name (a compile error) rather than on the defect.
//
// This arm is load-bearing in the direction that matters: if someone ever
// replaces the durable record with something that does not actually persist,
// the byte-level check below still passes but TestARefusalSurvives... fails.
func TestThePreFixSourceHadNoDurableRecord(t *testing.T) {
	const preFixBlob = "57df543f1611df3de33589974d509519a6255924"
	out, err := exec.Command("git", "cat-file", "blob", preFixBlob).Output()
	if err != nil {
		t.Skipf("git unavailable for by-value control: %v", err)
	}
	for _, marker := range []string{"refusalsFile", "writeRefusals", "loadRefusals"} {
		if strings.Contains(string(out), marker) {
			t.Fatalf("pre-fix blob must contain no %q; if it does, this control "+
				"is comparing against the wrong revision", marker)
		}
	}
	if !strings.Contains(string(out), "m.refusals[cause]++") {
		t.Fatal("pre-fix blob must contain the in-memory-only counter, so the " +
			"control is reading the defect and not an unrelated revision")
	}
}
