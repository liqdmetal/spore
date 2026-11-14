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

func recvFrames(t *testing.T, srv *httptest.Server, since uint64) []storedFrame {
	t.Helper()
	resp, err := http.Get(fmt.Sprintf("%s/recv?since=%d", srv.URL, since))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("recv status = %d", resp.StatusCode)
	}
	var out struct {
		Frames []storedFrame `json:"frames"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.Frames
}

func statusSeq(t *testing.T, srv *httptest.Server) uint64 {
	t.Helper()
	resp, err := http.Get(srv.URL + "/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	return st.Seq
}

// A bridge restarted with the same StateFile resumes its frame log and
// seq counter: clients keep their cursor place (no re-read, no skip),
// and new sends continue the sequence instead of reusing numbers.
func TestBridgePersistenceAcrossRestart(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "bridge-state.json")
	cfg := BridgeConfig{Region: "EU868", StateFile: stateFile}

	b1, srv1 := mustBridge(t, cfg)
	alice, _ := clientTo(srv1, "alice"), clientTo(srv1, "bob")
	ctx := context.Background()
	p1, p2 := mkPointer(11), mkPointer(12)
	if _, err := alice.PostPayload(ctx, "bob", p1, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.PostPayload(ctx, "bob", p2, 0); err != nil {
		t.Fatal(err)
	}
	// Client cursor: bob saw frame seq 1 and holds cursor 1.
	if got := statusSeq(t, srv1); got != 2 {
		t.Fatalf("seq before restart = %d, want 2", got)
	}
	if frames := recvFrames(t, srv1, 1); len(frames) != 2 || frames[0].Seq != 1 {
		t.Fatalf("recv since=1 before restart = %+v, want both frames", frames)
	}
	srv1.Close()

	// "Restart": a new bridge instance on the same state file.
	b2, srv2 := mustBridge(t, cfg)
	_ = b1
	if got := statusSeq(t, srv2); got != 2 {
		t.Fatalf("seq after restart = %d, want 2 (cursor reset)", got)
	}
	// The frame log survives, byte for byte.
	all := recvFrames(t, srv2, 0)
	if len(all) != 2 {
		t.Fatalf("frames after restart = %d, want 2", len(all))
	}
	if all[0].Payload != mustEnc(t, mkPointer(11)) || all[1].Payload != mustEnc(t, mkPointer(12)) {
		t.Fatal("frame payloads mutated across restart")
	}
	// Client holding cursor 1 sees only new frames, not a replay.
	if frames := recvFrames(t, srv2, 2); len(frames) != 1 || frames[0].Seq != 2 {
		t.Fatalf("recv since=2 after restart = %+v, want only seq 2", frames)
	}
	if frames := recvFrames(t, srv2, 3); len(frames) != 0 {
		t.Fatalf("recv since=3 after restart = %d frames, want 0", len(frames))
	}
	// New sends continue the sequence: no seq reuse.
	carol := clientTo(srv2, "carol")
	if _, err := carol.PostPayload(ctx, "bob", mkPointer(13), 0); err != nil {
		t.Fatal(err)
	}
	if got := statusSeq(t, srv2); got != 3 {
		t.Fatalf("seq after post-restart send = %d, want 3", got)
	}
	if frames := recvFrames(t, srv2, 2); len(frames) != 2 || frames[1].Seq != 3 {
		t.Fatalf("recv since=2 after new send = %+v, want seq 2,3", frames)
	}
	// Enqueued (radio-received) frames persist too.
	srv2.Close()
	if id := b2.Enqueue("dave", mustEnc(t, mkPointer(14))); id == "" {
		t.Fatal("enqueue returned empty id")
	}
	_, srv3 := mustBridge(t, cfg)
	if frames := recvFrames(t, srv3, 4); len(frames) != 1 || frames[0].From != "dave" {
		t.Fatalf("enqueued frame after second restart = %+v", frames)
	}
	if got := statusSeq(t, srv3); got != 4 {
		t.Fatalf("seq after second restart = %d, want 4", got)
	}
}

func mustEnc(t *testing.T, p []byte) string {
	t.Helper()
	enc, err := EncodePointer(p)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func TestBridgePersistenceCorruptFileIsError(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "bridge-state.json")
	if err := os.WriteFile(stateFile, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBridgeE(BridgeConfig{Region: "EU868", StateFile: stateFile}); err == nil {
		t.Fatal("corrupt state file must fail construction, not silently reset cursors")
	}
	// A missing file is a fresh bridge, not an error.
	if _, err := NewBridgeE(BridgeConfig{Region: "EU868", StateFile: filepath.Join(t.TempDir(), "absent.json")}); err != nil {
		t.Fatalf("missing state file must be a fresh bridge: %v", err)
	}
}
