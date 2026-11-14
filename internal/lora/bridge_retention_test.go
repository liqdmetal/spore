package lora

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

type recvResult struct {
	Frames        []storedFrame `json:"frames"`
	OldestSeq     uint64        `json:"oldest_seq"`
	CursorEvicted bool          `json:"cursor_evicted"`
}

func recvFull(t *testing.T, srv *httptest.Server, since uint64) recvResult {
	t.Helper()
	resp, err := http.Get(fmt.Sprintf("%s/recv?since=%d", srv.URL, since))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out recvResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Past the cap, only the newest frames survive — in memory AND on disk —
// seq is never reused, and a stale cursor gets an explicit eviction
// signal instead of silent replay, skip, or corruption.
func TestBridgeRetentionCapRestartAndEvictedCursor(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "bridge-state.json")
	cfg := BridgeConfig{Region: "EU868", StateFile: stateFile, MaxRetainedFrames: 5}

	_, srv1 := mustBridge(t, cfg)
	alice := clientTo(srv1, "alice")
	ctx := context.Background()
	for i := 1; i <= 8; i++ {
		if _, err := alice.PostPayload(ctx, "bob", mkPointer(byte(i)), 0); err != nil {
			t.Fatal(err)
		}
	}
	if got := statusSeq(t, srv1); got != 8 {
		t.Fatalf("seq = %d, want 8", got)
	}
	// Only the newest 5 (seq 4..8) are retained; 1..3 are trimmed.
	got := recvFull(t, srv1, 0)
	if len(got.Frames) != 5 || got.Frames[0].Seq != 4 || got.Frames[4].Seq != 8 {
		t.Fatalf("retained frames = %+v, want seq 4..8", got.Frames)
	}
	if got.OldestSeq != 4 || !got.CursorEvicted {
		t.Fatalf("since=0 past cap: oldest=%d evicted=%v, want 4/true", got.OldestSeq, got.CursorEvicted)
	}
	// The on-disk snapshot itself is bounded: 5 frames, not 8.
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	var st bridgeState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Frames) != 5 || st.Seq != 8 || st.Frames[0].Seq != 4 {
		t.Fatalf("persisted log = %d frames seq=%d first=%v, want 5/8/4", len(st.Frames), st.Seq, st.Frames)
	}
	srv1.Close()

	// Restart: bounded log and seq continuity survive.
	_, srv2 := mustBridge(t, cfg)
	if got := statusSeq(t, srv2); got != 8 {
		t.Fatalf("seq after restart = %d, want 8", got)
	}
	// Stale cursor (points at evicted frame 3): defined behavior.
	stale := recvFull(t, srv2, 3)
	if !stale.CursorEvicted || stale.OldestSeq != 4 {
		t.Fatalf("stale cursor: evicted=%v oldest=%d, want true/4", stale.CursorEvicted, stale.OldestSeq)
	}
	if len(stale.Frames) != 5 || stale.Frames[0].Seq != 4 {
		t.Fatalf("stale cursor frames = %+v, want retained-only 4..8", stale.Frames)
	}
	// Live cursor (points inside the retained window): no eviction flag.
	live := recvFull(t, srv2, 6)
	if live.CursorEvicted || len(live.Frames) != 3 {
		t.Fatalf("live cursor: evicted=%v frames=%d, want false/3", live.CursorEvicted, len(live.Frames))
	}
	// New send continues at seq 9 (never reused); still capped at 5.
	alice2 := clientTo(srv2, "alice")
	if _, err := alice2.PostPayload(ctx, "bob", mkPointer(9), 0); err != nil {
		t.Fatal(err)
	}
	if got := statusSeq(t, srv2); got != 9 {
		t.Fatalf("seq after trim+restart+send = %d, want 9", got)
	}
	after := recvFull(t, srv2, 0)
	if len(after.Frames) != 5 || after.Frames[0].Seq != 5 || after.Frames[4].Seq != 9 {
		t.Fatalf("second cap window = %+v, want seq 5..9", after.Frames)
	}
	srv2.Close()
	// File stays bounded as more frames arrive: still exactly the
	// newest 5 frames on disk, seq advanced to 9.
	raw2, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	var st2 bridgeState
	if err := json.Unmarshal(raw2, &st2); err != nil {
		t.Fatal(err)
	}
	if len(st2.Frames) != 5 || st2.Seq != 9 || st2.Frames[0].Seq != 5 {
		t.Fatalf("persisted log after restart+send = %d frames seq=%d first=%v, want 5/9/5",
			len(st2.Frames), st2.Seq, st2.Frames)
	}
}

// Under the cap, behavior is exactly the persistence implementation's:
// nothing is trimmed, every cursor is live, no eviction is ever signaled.
func TestBridgeRetentionUnderCapUnchanged(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "bridge-state.json")
	_, srv := mustBridge(t, BridgeConfig{Region: "EU868", StateFile: stateFile}) // default cap
	alice := clientTo(srv, "alice")
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		if _, err := alice.PostPayload(ctx, "bob", mkPointer(byte(i)), 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, since := range []uint64{0, 1, 2, 3} {
		r := recvFull(t, srv, since)
		if r.CursorEvicted {
			t.Fatalf("since=%d under cap: eviction signaled, want none", since)
		}
		if r.OldestSeq != 1 {
			t.Fatalf("since=%d under cap: oldest=%d, want 1", since, r.OldestSeq)
		}
	}
	if frames := recvFrames(t, srv, 1); len(frames) != 3 {
		t.Fatalf("under-cap replay = %d frames, want all 3", len(frames))
	}
	// A non-positive cap means the default (10000), never unlimited:
	// 5 frames must all survive under it.
	neg := NewBridge(BridgeConfig{Region: "EU868", MaxRetainedFrames: -100})
	for i := 0; i < 5; i++ {
		neg.Enqueue("x", mustEnc(t, mkPointer(byte(i))))
	}
	if len(neg.frames) != 5 {
		t.Fatalf("non-positive cap must mean default, frames=%+v", neg.frames)
	}
	// In-memory mode (no state file) applies the same cap by default.
	b := NewBridge(BridgeConfig{Region: "EU868", MaxRetainedFrames: 3})
	for i := 0; i < 5; i++ {
		b.Enqueue("x", mustEnc(t, mkPointer(byte(i))))
	}
	if len(b.frames) != 3 || b.frames[0].Seq != 3 {
		t.Fatalf("in-memory cap: frames=%+v", b.frames)
	}
}
