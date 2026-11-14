package lora

import (
	"context"
	"errors"
	"testing"
)

// A stale cursor (frames evicted by the retention cap) must fail
// explicitly with *CursorEvictedError — never a silently partial
// tail — and resync from OldestSeq must recover the retained frames.
func TestListIncomingEvictedCursorResyncs(t *testing.T) {
	_, srv := mustBridge(t, BridgeConfig{Region: "EU868", MaxRetainedFrames: 5})
	alice := clientTo(srv, "alice")
	ctx := context.Background()
	for i := 1; i <= 8; i++ {
		if _, err := alice.PostPayload(ctx, "bob", mkPointer(byte(i)), 0); err != nil {
			t.Fatal(err)
		}
	}
	bob := clientTo(srv, "bob")

	// Cursor 3 points at evicted frames (retained window is 4..8).
	_, err := bob.ListIncoming(ctx, 3)
	var evicted *CursorEvictedError
	if !errors.As(err, &evicted) {
		t.Fatalf("stale cursor: err = %v, want *CursorEvictedError", err)
	}
	if evicted.Cursor != 3 || evicted.OldestSeq != 4 {
		t.Fatalf("eviction = %+v, want cursor 3 oldest 4", evicted)
	}
	// ResyncCursor implements chain.CursorResyncer.
	if next, ok := bob.ResyncCursor(err); !ok || next != 4 {
		t.Fatalf("ResyncCursor = %d/%v, want 4/true", next, ok)
	}
	// Resyncing from OldestSeq recovers exactly the retained window.
	got, err := bob.ListIncoming(ctx, evicted.OldestSeq)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 || got[0].ScanHeight != 4 || got[4].ScanHeight != 8 {
		t.Fatalf("resynced read = %+v, want seq 4..8", got)
	}

	// A live cursor is unaffected.
	if _, err := bob.ListIncoming(ctx, 6); err != nil {
		t.Fatalf("live cursor must not signal eviction: %v", err)
	}
	// Non-eviction errors are not resyncable.
	if _, ok := bob.ResyncCursor(errors.New("boom")); ok {
		t.Fatal("generic error must not be resyncable")
	}
	if _, ok := bob.ResyncCursor(nil); ok {
		t.Fatal("nil error must not be resyncable")
	}
}
