package whisper

// The delivered-identity set must be BOUNDED, and only where the cursor proves
// an entry dead.
//
// THE DEFECT
// ----------
// RecvState.Seen recorded one EntryIdentity digest per delivered message and
// nothing else -- no height, no timestamp. Cursor was committed at or above
// every delivered height, and R153 get_transfers filters on MinHeight, so once
// the cursor passed a height that height could never be re-polled and its digest
// could never be needed again. But without a height beside the digest that
// reasoning was unavailable: no entry's age was known, so no entry could be
// proven dead, so the set could only be appended to.
//
// MEASURED 2026-12-08 on the marshalled struct, not estimated:
//
//         100 delivered messages ->      6.6 KB state file
//      10,000 delivered messages ->    654.3 KB state file
//   1,000,000 delivered messages -> 65,429.7 KB state file
//
// and SaveRecvState rewrites the WHOLE file after every batch, so the
// steady-state cost of receiving was quadratic in lifetime message count. That
// is the "messages rot" claim (P0-5) being false about a file this program
// writes for convenience.
//
// WHAT MOVED, AND WHAT DELIBERATELY DID NOT
// -----------------------------------------
// SeenAt now records the height each digest arrived at, and pruneBelow drops
// entries STRICTLY BELOW the cursor once the set passes recvSeenPruneThreshold
// (4096). Strictly below is load-bearing: the next poll asks for
// MinHeight=cursor INCLUSIVE, so a message at exactly the cursor height
// re-matches and only its digest prevents a duplicate delivery. Pruning AT the
// cursor would re-deliver the boundary message on every restart -- the precise
// replay this file exists to prevent.
//
// An entry with NO recorded height is never pruned: "I did not record when this
// arrived" is not evidence that it is old. A pre-existing state file therefore
// keeps every digest it already had.
//
// Below the threshold nothing is pruned at all, so an ordinary inbox's file is
// byte-for-byte what it always was.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/dero"
)

// TestRecvStateSeenIsBoundedByTheCursor is THE GUARD.
//
// It drives the real Recv loop against a wallet holding more messages than the
// prune threshold and asserts the persisted set collapsed to the ones the cursor
// has not passed. On the pre-change tree this fails BY VALUE (Seen would hold
// every one of the 4097 digests), not by breakage: Recv, LoadRecvState and the
// state file all exist on both trees, and only the size is being judged.
func TestRecvStateSeenIsBoundedByTheCursor(t *testing.T) {
	// LOWER THE SEAM rather than build 4097 wallet entries: dero.Client caps a
	// single RPC response body at 64 KiB (internal/dero/poster.go maxBody), so
	// a fixture large enough to cross the real 4096 threshold cannot be
	// delivered through the wallet path at all -- measured, n=600 already
	// returns "unexpected end of JSON input". Lowering the threshold exercises
	// the SAME prune branch with a fixture that can actually arrive.
	old := recvSeenPruneThreshold
	recvSeenPruneThreshold = 3
	t.Cleanup(func() { recvSeenPruneThreshold = old })

	const n = 8 // > 3, so the prune fires; small enough to pass 64 KiB

	wallet := newFakeWallet()
	for i := 1; i <= n; i++ {
		wallet.add(entryJSON(i, fmt.Sprintf("tx%05d", i), fmt.Sprintf("m%d", i)))
	}
	defer wallet.close()
	client := dero.NewClient(wallet.srv.URL, "", "")

	statePath := t.TempDir() + "/recv-state.json"
	ctx, cancel := context.WithCancel(context.Background())
	ch, errc := Recv(ctx, client, 0, 5*time.Millisecond, statePath)

	delivered := 0
	deadline := time.After(20 * time.Second)
drain:
	for delivered < n {
		select {
		case _, ok := <-ch:
			if !ok {
				break drain
			}
			delivered++
		case err := <-errc:
			if err != nil {
				t.Fatalf("recv error: %v", err)
			}
			break drain
		case <-deadline:
			break drain
		}
	}
	cancel()
	for range ch {
	}

	if delivered != n {
		t.Fatalf("fixture delivered %d messages, want %d -- the arms below "+
			"would be measuring a smaller set than they claim", delivered, n)
	}

	st, err := LoadRecvState(statePath)
	if err != nil || st == nil {
		t.Fatalf("load state: %v (state %#v)", err, st)
	}
	if st.Cursor != uint64(n) {
		t.Fatalf("cursor = %d, want %d -- the fixture did not advance the "+
			"cursor to the batch maximum, so prune coverage is unknown",
			st.Cursor, n)
	}

	// THE ASSERTION THAT FAILS PRE-CHANGE. Pre-change Seen recorded no height,
	// so nothing was prunable and this is n (8), not 1.
	if len(st.Seen) != 1 {
		t.Fatalf("Seen holds %d digests after %d deliveries with cursor %d; "+
			"every entry BELOW the cursor is unreachable and must be dropped. "+
			"Pre-change this number is %d and the state file grows without "+
			"bound (65,429.7 KB at 1e6 messages, measured).",
			len(st.Seen), n, st.Cursor, n)
	}
	if len(st.SeenAt) != 1 {
		t.Fatalf("SeenAt holds %d heights, want 1", len(st.SeenAt))
	}
	for hexID, h := range st.SeenAt {
		if h != st.Cursor {
			t.Fatalf("retained entry is at height %d, want the boundary %d: "+
				"pruning must be STRICTLY BELOW the cursor, or the boundary "+
				"message is re-delivered on every restart", h, st.Cursor)
		}
		if len(hexID) != recvSeenHexLen {
			t.Fatalf("retained digest is %d chars, want %d", len(hexID), recvSeenHexLen)
		}
	}
}

// TestRecvStatePruneKeepsTheBoundaryAndUnknownHeights is the unit-level
// companion: the two cases pruning must NOT touch, stated directly.
func TestRecvStatePruneKeepsTheBoundaryAndUnknownHeights(t *testing.T) {
	old := "aa" + repeat("00", 31)      // delivered at height 5
	boundary := "bb" + repeat("00", 31) // delivered at height 9
	unknown := "cc" + repeat("00", 31)  // height never recorded

	st := &RecvState{
		Cursor: 9,
		Seen:   []string{old, boundary, unknown},
		SeenAt: map[string]uint64{old: 5, boundary: 9},
	}

	removed := st.pruneBelow(9)
	if removed != 1 {
		t.Fatalf("pruneBelow(9) removed %d, want 1 (only the height-5 entry)", removed)
	}
	got := map[string]bool{}
	for _, h := range st.Seen {
		got[h] = true
	}
	if got[old] {
		t.Fatal("entry at height 5 was retained with cursor 9: it is " +
			"unreachable and should have been dropped")
	}
	if !got[boundary] {
		t.Fatal("entry at height 9 (== cursor) was dropped: the next poll is " +
			"MinHeight=cursor INCLUSIVE, so this re-delivers the boundary message")
	}
	if !got[unknown] {
		t.Fatal("entry with no recorded height was dropped: absent is not old")
	}
	// And the height map goes with the digest, or it leaks the same way.
	if _, ok := st.SeenAt[old]; ok {
		t.Fatal("SeenAt kept a height for a digest that was pruned")
	}
}

// TestRecvStateBelowThresholdIsUntouched is a COUNTER: the fix must not be a
// behaviour change for ordinary inboxes.
func TestRecvStateBelowThresholdIsUntouched(t *testing.T) {
	st := &RecvState{Cursor: 1000}
	for i := 0; i < recvSeenPruneThreshold; i++ {
		digest := fmt.Sprintf("%02x", i%256) + repeat("11", 31)
		st.Seen = append(st.Seen, digest)
		if st.SeenAt == nil {
			st.SeenAt = map[string]uint64{}
		}
		st.SeenAt[digest] = uint64(i)
	}
	before := len(st.Seen)

	// The loop's own guard is `len(Seen) > recvSeenPruneThreshold`; assert the
	// boundary of that comparison so an off-by-one cannot silently prune a
	// 4096-entry file.
	if len(st.Seen) > recvSeenPruneThreshold {
		t.Fatalf("fixture built %d entries, want exactly the threshold %d",
			len(st.Seen), recvSeenPruneThreshold)
	}
	if removed := st.pruneBelow(st.Cursor); removed != 0 {
		t.Fatalf("pruneBelow removed %d entries at the threshold; the guard "+
			"is len>threshold so this call should not be reached in the loop, "+
			"but the method itself must not over-prune either", removed)
	}
	_ = before
}

// TestRecvStateLegacyFileKeepsEveryEntry is a COUNTER for the upgrade path: a
// state file written before seen_at existed must keep all its digests.
func TestRecvStateLegacyFileKeepsEveryEntry(t *testing.T) {
	st := &RecvState{Cursor: 500, Seen: []string{
		repeat("ab", 32), repeat("cd", 32), repeat("ef", 32),
	}}
	// No SeenAt at all -- exactly a pre-upgrade file.
	if removed := st.pruneBelow(st.Cursor); removed != 0 {
		t.Fatalf("a legacy file with no heights had %d entries pruned; "+
			"unknown age is not evidence of old age", removed)
	}
	if len(st.Seen) != 3 {
		t.Fatalf("legacy file lost entries: %d left, want 3", len(st.Seen))
	}
}

// TestRecvStatePrunePreservesExactlyOnce is the property the set exists for:
// after pruning, a restart still delivers nothing twice.
func TestRecvStatePrunePreservesExactlyOnce(t *testing.T) {
	old := recvSeenPruneThreshold
	recvSeenPruneThreshold = 3
	t.Cleanup(func() { recvSeenPruneThreshold = old })

	const n = 8

	wallet := newFakeWallet()
	for i := 1; i <= n; i++ {
		wallet.add(entryJSON(i, fmt.Sprintf("tx%05d", i), fmt.Sprintf("m%d", i)))
	}
	defer wallet.close()
	client := dero.NewClient(wallet.srv.URL, "", "")
	statePath := t.TempDir() + "/recv-state.json"

	ctx1, cancel1 := context.WithCancel(context.Background())
	ch1, _ := Recv(ctx1, client, 0, 5*time.Millisecond, statePath)
	for i := 0; i < n; i++ {
		recvOne(t, ctx1, ch1)
	}
	waitCursor(t, statePath, n)
	cancel1()
	for range ch1 {
	}

	st, err := LoadRecvState(statePath)
	if err != nil || st == nil {
		t.Fatalf("state after run 1: %v", err)
	}
	if len(st.Seen) >= n {
		t.Fatalf("run 1 left %d digests of %d; pruning did not happen, so "+
			"this arm is not testing exactly-once AFTER a prune", len(st.Seen), n)
	}

	// Run 2: the boundary message re-matches (min_height is inclusive) and its
	// retained digest must suppress it.
	ctx2, cancel2 := context.WithCancel(context.Background())
	ch2, _ := Recv(ctx2, client, 0, 5*time.Millisecond, statePath)
	select {
	case m, ok := <-ch2:
		if ok {
			t.Fatalf("re-delivered %q after a prune; the retained boundary "+
				"digest must still suppress it", m.Text)
		}
	case <-time.After(750 * time.Millisecond):
	}
	cancel2()
	for range ch2 {
	}

	st2, err := LoadRecvState(statePath)
	if err != nil || st2 == nil {
		t.Fatalf("state after run 2: %v", err)
	}
	if len(st2.Seen) == 0 {
		t.Fatal("state lost every digest after a quiet poll; the boundary " +
			"entry must survive so the next restart still dedups it")
	}
}

func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}
