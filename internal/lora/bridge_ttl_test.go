package lora

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Frames expire by age even on a quiet bridge: no new sends needed, the
// read path itself drops them, and a restart does not resurrect frames
// that aged out while the bridge was down.
func TestBridgeFrameTTLQuietExpiryAndRestart(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "bridge-state.json")
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	cfg := BridgeConfig{Region: "EU868", StateFile: stateFile, FrameTTL: time.Hour,
		Now: func() time.Time { return now }}

	_, srv1 := mustBridge(t, cfg)
	alice := clientTo(srv1, "alice")
	ctx := context.Background()
	if _, err := alice.PostPayload(ctx, "bob", mkPointer(21), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.PostPayload(ctx, "bob", mkPointer(22), 0); err != nil {
		t.Fatal(err)
	}
	if frames := recvFrames(t, srv1, 0); len(frames) != 2 {
		t.Fatalf("frames before expiry = %d, want 2", len(frames))
	}
	srv1.Close()

	// "Quiet" hour passes with no traffic at all; the bridge restarts.
	now = now.Add(2 * time.Hour)
	_, srv2 := mustBridge(t, cfg)
	// Expired at load: nothing is served, seq continuity holds.
	if frames := recvFrames(t, srv2, 0); len(frames) != 0 {
		t.Fatalf("frames after aged-out restart = %d, want 0", len(frames))
	}
	if got := statusSeq(t, srv2); got != 2 {
		t.Fatalf("seq after restart = %d, want 2 (never reset by expiry)", got)
	}
	r := recvFull(t, srv2, 0)
	if !r.CursorEvicted {
		t.Fatalf("cursor 0 over expired log: evicted=%v, want true (frames existed and aged out)", r.CursorEvicted)
	}
	// A new send gets the next seq (no reuse) and is fresh, not expired.
	alice2 := clientTo(srv2, "alice")
	if _, err := alice2.PostPayload(ctx, "bob", mkPointer(23), 0); err != nil {
		t.Fatal(err)
	}
	frames := recvFrames(t, srv2, 0)
	if len(frames) != 1 || frames[0].Seq != 3 {
		t.Fatalf("fresh frame after expiry = %+v, want only seq 3", frames)
	}
	if frames[0].At.IsZero() {
		t.Fatal("stored frame has no timestamp (TTL cannot work)")
	}
	srv2.Close()
	// The persisted snapshot itself dropped the expired frames.
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	var st bridgeState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Frames) != 1 || st.Frames[0].Seq != 3 {
		t.Fatalf("persisted frames after mutation = %+v, want only seq 3", st.Frames)
	}
}

// TTL expiry on the read path with no restart in between (quiet bridge):
// advancing time alone makes /recv stop serving the frames.
func TestBridgeFrameTTLExpiresOnRead(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	_, srv := mustBridge(t, BridgeConfig{Region: "EU868",
		Now: func() time.Time { return now }}) // default TTL (24h)
	alice := clientTo(srv, "alice")
	ctx := context.Background()
	if _, err := alice.PostPayload(ctx, "bob", mkPointer(31), 0); err != nil {
		t.Fatal(err)
	}
	if frames := recvFrames(t, srv, 0); len(frames) != 1 {
		t.Fatalf("fresh frame missing: %d", len(frames))
	}
	now = now.Add(25 * time.Hour) // past the default 24h TTL, no traffic
	if frames := recvFrames(t, srv, 0); len(frames) != 0 {
		t.Fatalf("expired frame still served on quiet bridge: %+v", frames)
	}
}

// FrameTTL negative disables age expiry entirely.
func TestBridgeFrameTTLDisabled(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	_, srv := mustBridge(t, BridgeConfig{Region: "EU868", FrameTTL: -1,
		Now: func() time.Time { return now }})
	alice := clientTo(srv, "alice")
	ctx := context.Background()
	if _, err := alice.PostPayload(ctx, "bob", mkPointer(41), 0); err != nil {
		t.Fatal(err)
	}
	now = now.Add(1000 * 24 * time.Hour)
	if frames := recvFrames(t, srv, 0); len(frames) != 1 {
		t.Fatalf("disabled TTL must never expire: %d frames", len(frames))
	}
}
