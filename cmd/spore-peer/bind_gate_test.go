package main

// The spore-peer listener carries no credential field at all (WIRE_SPEC §5), so
// a non-loopback bind is fetchable by anyone who can reach the port. The Go
// `spore serve` command has gated exactly this listener since it was added; this
// binary — which documents the SAME `--listen 0.0.0.0:8099` workflow in
// docs/PEER_SETUP.md:214 and docs/CARRIER_MATRIX.md:67 — did not, so which door
// an operator walked through decided whether the gate applied.
//
// MEASURED BEFORE THE FIX, on the built binary:
//
//	spore-peer serve --dir <hold> --listen 0.0.0.0:38099
//	  -> stdout "LISTEN [::]:38099", exit 0
//	  -> netstat: TCP 0.0.0.0:38099 LISTENING, TCP [::]:38099 LISTENING
//	  -> no credential, no acknowledgement required, one generic honest-limit
//	     line on stderr that names no flag and does not refuse anything
//
// The fix routes the listen value through safehttp.CheckUnauthenticatedBind,
// the same gate `spore serve` and `-store-serve` already use, with the same
// shape: explicit consent via --allow-remote plus a stated limit. It is NOT
// CheckBind, because requiring a bearer token here would advertise an auth the
// transport cannot enforce — the halt-flag-nobody-consults defect — and refusing
// every non-loopback bind would outlaw a documented workflow.
//
// NEGATIVE CONTROL: the arms below run the real binary. The refusal arms FAIL on
// the pre-fix tree by VALUE — the process binds and serves until the bounded
// wait expires — so none of them can pass by a missing symbol. The two controls
// pass on BOTH trees, so a "fix" that refused every bind would fail them.

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// buildPeerBinary compiles cmd/spore-peer once per test and returns its path.
func buildPeerBinary(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "spore-peer")
	if os.PathSeparator == '\\' {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/spore-peer")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/spore-peer: %v\n%s", err, out)
	}
	return bin
}

// bounded runs the binary and returns its combined output and whether it exited
// inside the window. BOUNDED ON PURPOSE: on the pre-fix tree the refusal arms do
// not exit at all — the process binds the non-loopback address and serves
// forever — so an unbounded wait would HANG the suite instead of failing it, and
// a control that hangs reports nothing.
func bounded(t *testing.T, window time.Duration, bin string, args ...string) (string, bool) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var mu sync.Mutex
	var buf strings.Builder
	cmd.Stdout = &lockedWriter{mu: &mu, b: &buf}
	cmd.Stderr = &lockedWriter{mu: &mu, b: &buf}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", bin, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		mu.Lock()
		out := buf.String()
		mu.Unlock()
		if err != nil {
			out += "\n[exit: " + err.Error() + "]"
		}
		return out, true
	case <-time.After(window):
		_ = cmd.Process.Kill()
		<-done
		mu.Lock()
		out := buf.String()
		mu.Unlock()
		return out, false
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *strings.Builder
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

// freePort returns a port that was bindable on all interfaces a moment ago.
// Used instead of :0 in the refusal arms so "nothing was left listening" can be
// checked by re-binding the same port after the process exits.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a port: %v", err)
	}
	defer ln.Close()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split reserved addr: %v", err)
	}
	return port
}

// TestServeRefusesNonLoopbackBindWithoutAck is the primary guard: the surface
// must not come up.
func TestServeRefusesNonLoopbackBindWithoutAck(t *testing.T) {
	bin := buildPeerBinary(t)
	hold := t.TempDir()
	// "::" (not "[:]") because net.JoinHostPort brackets a bare IPv6 host itself;
	// passing a pre-bracketed value produced "[[:]]:port" and the process failed
	// with "missing port in address" instead of reaching the gate -- a WRONG-REASON
	// failure that bounds nothing. Measured, then fixed.
	for _, listen := range []string{"0.0.0.0", "::", ""} {
		port := freePort(t)
		addr := net.JoinHostPort(listen, port)
		if listen == "" {
			addr = ":" + port
		}
		out, exited := bounded(t, 20*time.Second, bin, "serve", "--dir", hold, "--listen", addr)
		if !exited {
			t.Errorf("spore-peer serve --listen %s with no --allow-remote was still "+
				"SERVING after 20s; it must refuse a non-loopback bind on an "+
				"unauthenticated transport. Output so far:\n%s", addr, out)
			continue
		}
		if !strings.Contains(out, "refusing to listen") {
			t.Errorf("spore-peer serve --listen %s exited, but not with the safehttp "+
				"refusal -- something else is failing. Output:\n%s", addr, out)
			continue
		}
		// The refusal must name the escape hatch, or an operator cannot act on it.
		if !strings.Contains(out, "--allow-remote") {
			t.Errorf("the refusal for %s does not name --allow-remote, so an operator "+
				"cannot act on it. Output:\n%s", addr, out)
		}
		// And it must state WHAT is exposed, since the operator is being asked to
		// accept a specific exposure rather than a generic denial.
		if !strings.Contains(out, "NO authentication") {
			t.Errorf("the refusal for %s does not state that this transport has no "+
				"authentication, so the operator cannot judge what they are "+
				"accepting. Output:\n%s", addr, out)
		}
		// Nothing may be left listening: a refusal that binds first and complains
		// second is not a gate.
		ln, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", port))
		if err != nil {
			t.Errorf("after refusing %s the port is still not bindable (%v), so the "+
				"listener was opened before the gate ran", addr, err)
		} else {
			ln.Close()
		}
	}
}

// TestServeNonLoopbackProceedsWithAck pins the other half: the acknowledgement
// must be an escape hatch, not a second refusal. Without it the guard above
// would be satisfiable by refusing remote binds unconditionally, which breaks
// the documented PEER_SETUP workflow.
//
// HONEST LIMIT: this arm cannot fail by VALUE on the pre-fix tree, because
// --allow-remote did not exist there and the process exits with "flag provided
// but not defined". It is therefore not a load-bearing arm — it bounds the FINAL
// tree against over-refusal, while the arms in the test above are the ones that
// measure the defect.
func TestServeNonLoopbackProceedsWithAck(t *testing.T) {
	bin := buildPeerBinary(t)
	hold := t.TempDir()
	port := freePort(t)
	addr := net.JoinHostPort("0.0.0.0", port)

	cmd := exec.Command(bin, "serve", "--dir", hold, "--listen", addr, "--allow-remote")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start with --allow-remote: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	// The assertion is that it STARTS and LISTENS, not that the port is
	// reachable from elsewhere.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 250*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("--allow-remote did not let spore-peer serve bind %s; the flag is a "+
		"second refusal rather than an escape hatch", addr)
}

// TestLoopbackDefaultStillWorksWithoutAnyFlag is a CONTROL: it passes on BOTH
// trees, so the guard above cannot be satisfied by a daemon that never starts.
func TestLoopbackDefaultStillWorksWithoutAnyFlag(t *testing.T) {
	bin := buildPeerBinary(t)
	hold := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a loopback port: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	cmd := exec.Command(bin, "serve", "--dir", hold, "--listen", addr)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start loopback: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the loopback default %s with no flags never came up", addr)
}

// TestHonestLimitIsStillStatedOnLoopback is a CONTROL, passing on BOTH trees: the
// stated limit is the part of this surface that was already honest, and a fix
// that swapped it for a bare refusal would lose information the operator needs.
func TestHonestLimitIsStillStatedOnLoopback(t *testing.T) {
	bin := buildPeerBinary(t)
	hold := t.TempDir()
	port := freePort(t)
	addr := net.JoinHostPort("127.0.0.1", port)
	out, exited := bounded(t, 3*time.Second, bin, "serve", "--dir", hold, "--listen", addr)
	if exited && !strings.Contains(out, "unauthenticated direct TCP") {
		// Exited early is fine only if it was not our gate firing on loopback.
		if strings.Contains(out, "refusing to listen") {
			t.Fatalf("a loopback bind was refused, which is the fail-closed shape "+
				"this gate must not have. Output:\n%s", out)
		}
	}
	if !strings.Contains(out, "unauthenticated direct TCP") {
		t.Fatalf("the honest-limit line is missing on a loopback bind, so the "+
			"operator is not told what this transport is. Output:\n%s", out)
	}
	_ = fmt.Sprintf("%s", out)
}
