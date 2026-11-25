package main

// The derosim listener was the one network surface in spore that never called
// safehttp.CheckBind, and safehttp's own package doc says every command that
// serves must route its -listen value through that gate.
//
// MEASURED BEFORE THE FIX, on the real binary:
//
//	spore derosim serve -listen 0.0.0.0:20277
//	  -> "derosim listening on http://[::]:20277"
//	  -> GET  /debug/state  returned every party's balances and addresses (200)
//	  -> POST /debug/bump   returned {"height":5}                      (200)
//
// So a home node could be told to listen on a real interface and come up as an
// unauthenticated read of balances plus an unauthenticated state MUTATION -- the
// simulator's chain could be advanced by anyone who could reach the port. That
// is audit class C1/C2, and ROADMAP-PRODUCTION P0-1 states the rule: a listener
// that can touch user data binds to loopback unless the operator opts into a real
// interface, and anything that crosses a network boundary authenticates the
// other side.
//
// These tests pin both halves of the repair:
//
//  1. a non-loopback bind without a token is REFUSED, and
//  2. when a token IS configured it is enforced on every route, not merely
//     advertised -- measured before the fix there was no -token flag at all.
//
// The negative control is the loopback bind: it must still come up WITHOUT a
// token, so a "fix" that refused every bind or required a token always would
// fail the control rather than pass the guard.

import (
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestDerosimRefusesNonLoopbackBindWithoutToken is the primary guard.
func TestDerosimRefusesNonLoopbackBindWithoutToken(t *testing.T) {
	bin := buildSporeBinary(t)
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0"} {
		// BOUNDED on purpose. On the pre-fix tree this command does not exit at
		// all: it binds the non-loopback address and serves forever, so an
		// unbounded CombinedOutput would HANG the suite instead of failing it --
		// measured: the first version of this test sat for 600s on the pre-fix
		// tree and was killed. A control that hangs reports nothing, so the wait
		// is capped and a timeout is scored as the guard failing for the reason
		// the guard exists: the surface came up.
		out, exited := runBounded(t, 20*time.Second, bin,
			"derosim", "serve", "-listen", addr)
		if !exited {
			t.Errorf("derosim serve -listen %s with no token was still SERVING after "+
				"20s; it must refuse a non-loopback bind instead of coming up. "+
				"Output so far:\n%s", addr, out)
			continue
		}
		text := out
		if !strings.Contains(text, "refusing to listen") {
			t.Errorf("derosim serve -listen %s refused, but not with the safehttp "+
				"refusal -- the guard may be something else failing. Output:\n%s",
				addr, text)
		}
		if !strings.Contains(text, "-token") {
			t.Errorf("the refusal for %s does not name the -token escape hatch, so "+
				"an operator cannot act on it. Output:\n%s", addr, text)
		}
	}
}

// runBounded runs a command, waits up to limit for it to exit, and kills it if it
// does not. It reports whether the command exited on its own.
func runBounded(t *testing.T, limit time.Duration, bin string, args ...string) (string, bool) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var buf strings.Builder
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %v: %v", args, err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
		return buf.String(), true
	case <-time.After(limit):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
		return buf.String(), false
	}
}

// TestDerosimLoopbackBindStillWorksWithoutToken is the negative control: the
// default path must be untouched, or the guard above would be satisfied by a
// server that can never start at all.
func TestDerosimLoopbackBindStillWorksWithoutToken(t *testing.T) {
	bin := buildSporeBinary(t)
	addr := fmt.Sprintf("127.0.0.1:%d", freeDerosimPort(t))
	proc := startDerosim(t, bin, "derosim", "serve", "-listen", addr)
	if !waitForListen(t, addr, 15*time.Second) {
		t.Fatalf("loopback bind %s with no token never came up; output:\n%s",
			addr, proc.output())
	}
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("healthz on the loopback default failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz on loopback = %d, want 200; output:\n%s",
			resp.StatusCode, proc.output())
	}
}

// TestDerosimTokenGatesEveryRoute pins the second half: once a token is set, the
// balance dump and the state mutation are both behind it.
func TestDerosimTokenGatesEveryRoute(t *testing.T) {
	bin := buildSporeBinary(t)
	addr := fmt.Sprintf("127.0.0.1:%d", freeDerosimPort(t))
	const secret = "spore-derosim-test-token"
	proc := startDerosim(t, bin, "derosim", "serve", "-listen", addr, "-token", secret)
	if !waitForListen(t, addr, 15*time.Second) {
		t.Fatalf("derosim with -token never came up on %s; output:\n%s",
			addr, proc.output())
	}

	base := "http://" + addr
	cases := []struct {
		name   string
		method string
		path   string
		body   string
		auth   string
		want   int
	}{
		{"state without auth", http.MethodGet, "/debug/state", "", "", http.StatusUnauthorized},
		{"state with a wrong token", http.MethodGet, "/debug/state", "", "Bearer nope", http.StatusUnauthorized},
		{"state with no Bearer prefix", http.MethodGet, "/debug/state", "", secret, http.StatusUnauthorized},
		{"bump without auth", http.MethodPost, "/debug/bump", `{"blocks":5}`, "", http.StatusUnauthorized},
		{"healthz without auth", http.MethodGet, "/healthz", "", "", http.StatusUnauthorized},
		{"state with the right token", http.MethodGet, "/debug/state", "", "Bearer " + secret, http.StatusOK},
		{"bump with the right token", http.MethodPost, "/debug/bump", `{"blocks":1}`, "Bearer " + secret, http.StatusOK},
	}
	for _, c := range cases {
		req, err := http.NewRequest(c.method, base+c.path, strings.NewReader(c.body))
		if err != nil {
			t.Fatalf("building request for %q: %v", c.name, err)
		}
		if c.auth != "" {
			req.Header.Set("Authorization", c.auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s = %d, want %d", c.name, resp.StatusCode, c.want)
		}
	}
}

// freeDerosimPort reserves and releases a loopback port for a subprocess to bind.
// A closed listener's port is not held, so this is a window rather than a lock; it
// keeps the suite off any fixed port.
func freeDerosimPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving a port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// derosimProc runs a derosim serve subprocess and keeps its output readable for
// failure messages. It is killed when the test ends, so no listener survives a
// failing run.
type derosimProc struct {
	cmd *exec.Cmd
	buf *strings.Builder
}

func startDerosim(t *testing.T, bin string, args ...string) *derosimProc {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var buf strings.Builder
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %v: %v", args, err)
	}
	p := &derosimProc{cmd: cmd, buf: &buf}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_, _ = cmd.Process.Wait()
	})
	return p
}

func (p *derosimProc) output() string { return p.buf.String() }

// waitForListen polls until the address accepts a TCP connection. Polling is
// used rather than reading the child's stdout because the child buffers its
// banner and a test that waited on text would hang when the bind fails for a
// reason it does not print.
func waitForListen(t *testing.T, addr string, limit time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}
