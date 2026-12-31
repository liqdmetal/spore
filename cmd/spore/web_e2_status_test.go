package main

// /e2/status is the non-destructive probe browser UIs (the extension side
// panel) use to learn whether `spore web -e2-dir` is live and whether it may
// send at all.
//
// The consequence it must never have: /e2/recv advances the persisted cursor,
// so a connection test built on /e2/recv would silently drain the user's mail
// into a page that is not listening. These arms prove the probe answers,
// refuses without the token when one is set, reports the gating honestly
// (e2 present but -allow-browser-spend absent => can_send false), and leaves
// no recv cursor behind.

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func webStatusJSON(t *testing.T, body string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("/e2/status did not return JSON: %v; body=%q", err, trunc(body, 200))
	}
	return m
}

func TestWebE2StatusWithoutKitAndWithToken(t *testing.T) {
	// No -e2-dir: the probe answers, and says E2 is off.
	base, stop := webTokenServer(t, "")
	defer stop()
	code, body := doWeb(t, "GET", base+"/e2/status", "", "")
	if code != 200 {
		t.Fatalf("GET /e2/status without kit = %d, want 200; body=%s", code, trunc(body, 200))
	}
	m := webStatusJSON(t, body)
	if m["ok"] != true || m["e2"] != false || m["can_send"] != false || m["can_recv"] != false {
		t.Errorf("/e2/status without kit = %v, want ok:true e2:false can_send:false can_recv:false", m)
	}

	// With a token: unauthenticated is refused, the token is served.
	tbase, tstop := webTokenServer(t, webTestSecret)
	defer tstop()
	code, body = doWeb(t, "GET", tbase+"/bridge", "", "")
	if code != 200 || !strings.Contains(body, "Spore wallet bridge") ||
		strings.Contains(body, "/e2/recv") || strings.Contains(body, "<script") {
		t.Fatal("wallet bridge must be static and leave the inbox to the extension")
	}
	code, _ = doWeb(t, "GET", tbase+"/e2/status", "", "")
	if code != 401 {
		t.Errorf("GET /e2/status without token = %d, want 401", code)
	}
	code, body = doWeb(t, "GET", tbase+"/e2/status", webTestSecret, "")
	if code != 200 {
		t.Fatalf("GET /e2/status with token = %d, want 200; body=%s", code, trunc(body, 200))
	}
}

func TestWebE2StatusWithKitDoesNotDrainMail(t *testing.T) {
	bin := buildSporeBinary(t)
	kit := filepath.Join(t.TempDir(), "kit")
	initCmd := exec.Command(bin, "init", "-dir", kit)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("spore init -dir failed: %v\n%s", err, out)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving a port: %v", err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port)
	ln.Close()

	cmd := exec.Command(bin, "web", "-listen", addr, "-e2-dir", kit, "-store", "disk://"+filepath.Join(kit, "bodies"))
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting spore web: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	base := "http://" + addr
	deadline := time.Now().Add(25 * time.Second)
	up := false
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			up = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !up {
		t.Fatalf("spore web -e2-dir never accepted a connection; output:\n%s", out.String())
	}

	code, body := doWeb(t, "GET", base+"/e2/status", "", "")
	if code != 200 {
		t.Fatalf("GET /e2/status with kit = %d, want 200; body=%s", code, trunc(body, 200))
	}
	m := webStatusJSON(t, body)
	if m["e2"] != true {
		t.Errorf("/e2/status with kit says e2=%v, want true", m["e2"])
	}
	if m["can_send"] != false || m["can_recv"] != false {
		t.Errorf("/e2/status without -wallet-rpc/-allow-browser-spend says can_send=%v can_recv=%v, want false/false (the routes are gated)",
			m["can_send"], m["can_recv"])
	}
	if m["chain"] != "dero" {
		t.Errorf("/e2/status chain = %v, want dero", m["chain"])
	}
	if _, err := os.Stat(filepath.Join(kit, "recv-cursor")); err == nil {
		t.Errorf("/e2/status wrote recv-cursor: the readiness probe must be non-destructive (recv advances the cursor)")
	}
}
