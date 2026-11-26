package notify

// BEHAVIOURAL NEGATIVE CONTROL for outbox retention.
//
// This file deliberately references ONLY API that exists before the retention
// fix (NewOutbox / Enqueue / os.Stat). That is the whole point: dropped into the
// PRE-FIX tree it must COMPILE and then FAIL, proving the defect is real and the
// guard in outbox_retention_test.go is load-bearing.
//
// A control that dies on a missing symbol would prove only that the fix added a
// name. The package guard file for the fix necessarily cannot compile pre-fix
// (it calls SetRetention/RetentionStats, which are the fix), so this separate
// arm exists to carry the behavioural half of the evidence.

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestControlDefaultQueueIsBoundedOnDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "outbox", "alice.jsonl")

	d, err := New(Options{WebhookURL: "http://127.0.0.1:9/hook"})
	if err != nil {
		t.Fatalf("dispatcher: %v", err)
	}
	o, err := NewOutbox(path, d, time.Hour) // long retry: worker cannot drain
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	defer o.Close()

	const n = 3000
	const ceiling = 1500 // a literal, not DefaultMaxPending, which is the fix
	for i := 0; i < n; i++ {
		e := Event{TxID: fmt.Sprintf("0xdeadbeef%056d", i),
			Subject: "Spore private message pending", Received: time.Now().UTC()}
		if err := o.Enqueue(e); err != nil {
			t.Fatalf("Enqueue(%d): %v", i, err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read queue: %v", err)
	}
	lines := 0
	for _, b := range raw {
		if b == '\n' {
			lines++
		}
	}
	if lines > ceiling {
		t.Fatalf("queue holds %d line(s) and %d byte(s) after %d enqueues with "+
			"no bound ever set; a default that writes an unbounded "+
			"message-metadata file into the operator's tree is not compostable "+
			"(P0-5)", lines, len(raw), n)
	}
}
