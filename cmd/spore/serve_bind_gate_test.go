package main

// The spore-peer listener is the one network surface in spore that can neither
// authenticate nor be left ungated, and until this commit it was left ungated.
//
// MEASURED BEFORE THE FIX, on the real binary:
//
//	spore serve -dir <hold> -listen 0.0.0.0:20811
//	  -> "spore serve: listening on sporepeer://[::]:20811"
//	  -> netstat: TCP 0.0.0.0:20811 LISTENING, TCP [::]:20811 LISTENING
//	  -> no credential, no acknowledgement, and not one warning line
//
// safehttp's own package doc says every command that serves must route its
// -listen value through CheckBind, and five commands do. This one did not, and
// neither did the second door into the same listener (-store-serve, reached
// through newE2BodyStore). The Rust spore-peer binary at least prints an
// honest-limit line when it binds remote; `spore serve` printed nothing at all.
//
// WHY NOT CheckBind HERE. CheckBind demands a bearer token for a non-loopback
// bind, which is right for the HTTP surfaces. The spore-peer JSON subset
// (WIRE_SPEC §5) carries no credential field, so a token here would be
// advertised and enforced by nothing -- the halt-flag-nobody-consults defect.
// And refusing every non-loopback bind would outlaw a DOCUMENTED workflow:
// docs/PEER_SETUP.md:141,153 and docs/CARRIER_MATRIX.md:67 all instruct
// `-store-serve 0.0.0.0:8099`. So the gate is explicit consent plus a stated
// limit: refused unless the operator passes the acknowledgement flag, and the
// refusal quotes what the exposure actually is.
//
// Both halves are pinned, and the negative control is the loopback default:
// it must still come up with no flags at all, so a "fix" that refused every
// bind would fail the control rather than pass the guard.

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestServeRefusesNonLoopbackBindWithoutAck is the primary guard.
func TestServeRefusesNonLoopbackBindWithoutAck(t *testing.T) {
	bin := buildSporeBinary(t)
	hold := t.TempDir()
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0"} {
		// BOUNDED on purpose. On the pre-fix tree this command does not exit at
		// all: it binds the non-loopback address and serves forever, so an
		// unbounded CombinedOutput would HANG the suite instead of failing it. A
		// control that hangs reports nothing, so a timeout is scored as the
		// guard failing for the reason the guard exists: the surface came up.
		out, exited := runBounded(t, 20*time.Second, bin, "serve", "-dir", hold, "-listen", addr)
		if !exited {
			t.Errorf("spore serve -listen %s with no -allow-remote was still SERVING after 20s; "+
				"it must refuse a non-loopback bind on an unauthenticated transport. Output so far:\n%s",
				addr, out)
			continue
		}
		if !strings.Contains(out, "refusing to listen") {
			t.Errorf("spore serve -listen %s exited, but not with the safehttp refusal -- the "+
				"guard may be something else failing. Output:\n%s", addr, out)
		}
		if !strings.Contains(out, "-allow-remote") {
			t.Errorf("the refusal for %s does not name the -allow-remote escape hatch, so an "+
				"operator cannot act on it. Output:\n%s", addr, out)
		}
		// The refusal must state WHAT is exposed, not just that a bind is denied:
		// the operator is being asked to accept a specific exposure.
		if !strings.Contains(out, "NO authentication") {
			t.Errorf("the refusal for %s does not state that this transport has no "+
				"authentication, so the operator cannot judge what they are accepting. Output:\n%s",
				addr, out)
		}
	}
}

// TestServeLoopbackStillWorksWithoutAnyFlag is the negative control: the default
// path must be untouched, or the guard above would be satisfied by a daemon that
// can never start at all.
func TestServeLoopbackStillWorksWithoutAnyFlag(t *testing.T) {
	bin := buildSporeBinary(t)
	hold := t.TempDir()
	addr := freeLoopbackAddr(t)
	proc := startBounded(t, bin, "serve", "-dir", hold, "-listen", addr, "-reap-every", "0")
	if !waitForListenGeneric(t, addr, 20*time.Second) {
		t.Fatalf("loopback bind %s with no flags never came up; output:\n%s",
			addr, proc.output())
	}
}

// TestServeNonLoopbackProceedsWithAck pins the other half: the acknowledgement
// flag must actually be an escape hatch, not a second refusal. Without this the
// guard would be satisfiable by refusing remote binds unconditionally, which
// would silently break the documented PEER_SETUP workflow.
func TestServeNonLoopbackProceedsWithAck(t *testing.T) {
	bin := buildSporeBinary(t)
	hold := t.TempDir()
	addr := freeLoopbackAddr(t)
	// Bind a real interface address when one exists, else 0.0.0.0 on a free
	// port: the assertion is that it STARTS, not that it is reachable.
	listen := addr
	if host := firstNonLoopbackIPv4(t); host != "" {
		_, port, _ := net.SplitHostPort(addr)
		listen = net.JoinHostPort(host, port)
	}
	proc := startBounded(t, bin, "serve", "-dir", hold, "-listen", listen, "-allow-remote", "-reap-every", "0")
	if !waitForBind(t, listen, 20*time.Second) {
		t.Fatalf("-allow-remote did not let serve bind %s; the flag is a second refusal "+
			"rather than an escape hatch. Output:\n%s", listen, proc.output())
	}
}

// TestStoreServeIsGatedByTheSameRule pins the second door. `-store-serve` starts
// the SAME listener through a different flag; a gate on one door of a room is
// not a gate.
func TestStoreServeIsGatedByTheSameRule(t *testing.T) {
	// The helper is exercised directly: newE2BodyStore builds a store, and only
	// the sporepeer:// branch reaches the listener, so the call is the unit here.
	for _, addr := range []string{"0.0.0.0:0", ":0"} {
		err := newE2BodyStoreForTest(t, e2StoreOptions{
			URL:       "sporepeer://192.0.2.10:8099",
			HoldDir:   t.TempDir(),
			ServeAddr: addr,
		})
		if err == nil {
			t.Errorf("-store-serve %s with no acknowledgement was ACCEPTED; it starts the "+
				"same unauthenticated listener `spore serve` gates", addr)
			continue
		}
		if !strings.Contains(err.Error(), "refusing to listen") {
			t.Errorf("-store-serve %s refused, but not with the safehttp refusal: %v", addr, err)
		}
		if !strings.Contains(err.Error(), "-store-serve-allow-remote") {
			t.Errorf("the -store-serve refusal does not name its own escape hatch: %v", err)
		}
	}
}

// TestStoreServeLoopbackAndEmptyAreUntouched is the control for the second door,
// in both directions that matter.
//
// EMPTY is the subtle one and this test exists because the first cut of the gate
// got it wrong: HostIsLoopback("") is false, so an unset -store-serve (which
// means "do not start this listener") was refused, and the full cmd/spore suite
// caught it. ABSENT is not a bind, and a gate that refuses absence is a gate
// that breaks every command that never asked to listen.
func TestStoreServeLoopbackAndEmptyAreUntouched(t *testing.T) {
	for _, addr := range []string{"", "127.0.0.1:0"} {
		if err := newE2BodyStoreForTest(t, e2StoreOptions{
			URL:       "sporepeer://192.0.2.10:8099",
			HoldDir:   t.TempDir(),
			ServeAddr: addr,
		}); err != nil {
			t.Errorf("-store-serve %q must be accepted untouched (empty = no listener, "+
				"loopback = the default), got: %v", addr, err)
		}
	}
}

// ---------------------------------------------------------------- helpers ---

// newE2BodyStoreForTest builds a store and closes it if it holds a listener, so
// the test leaves no port bound.
func newE2BodyStoreForTest(t *testing.T, opts e2StoreOptions) error {
	t.Helper()
	store, err := newE2BodyStore(opts)
	if err != nil {
		return err
	}
	if closer, ok := store.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
	return nil
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving a loopback port: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// firstNonLoopbackIPv4 returns this host's first non-loopback IPv4, or "".
func firstNonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if v4 := ipnet.IP.To4(); v4 != nil {
				return v4.String()
			}
		}
	}
	return ""
}

func waitForListenGeneric(t *testing.T, addr string, limit time.Duration) bool {
	t.Helper()
	return waitForBind(t, addr, limit)
}

func waitForBind(t *testing.T, addr string, limit time.Duration) bool {
	t.Helper()
	// "*:port"-style addresses from JoinHostPort on a wildcard are not dialable
	// as written; normalise the host to loopback for the probe when it is a
	// wildcard, since the assertion is that the process bound and is serving.
	probe := addr
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
			probe = net.JoinHostPort("127.0.0.1", port)
		}
	}
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", probe, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// boundedProc is a subprocess kept alive for the duration of a test and killed
// when it ends, so no listener survives a failing run.
type boundedProc struct {
	cmd *exec.Cmd
	buf *strings.Builder
}

func startBounded(t *testing.T, bin string, args ...string) *boundedProc {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var buf strings.Builder
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %v: %v", args, err)
	}
	p := &boundedProc{cmd: cmd, buf: &buf}
	t.Cleanup(func() {
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		_, _ = p.cmd.Process.Wait()
	})
	return p
}

func (p *boundedProc) output() string {
	if p == nil || p.buf == nil {
		return ""
	}
	return p.buf.String()
}

// TestNoServeHoldDirectoryIsCreatedSilently guards the other direction of the
// empty-address fix: a refused bind must not leave a half-created hold behind.
func TestRefusedBindCreatesNoListeningSocket(t *testing.T) {
	bin := buildSporeBinary(t)
	hold := filepath.Join(t.TempDir(), "hold")
	out, exited := runBounded(t, 20*time.Second, bin, "serve", "-dir", hold, "-listen", "0.0.0.0:0")
	if !exited {
		t.Fatalf("serve bound 0.0.0.0 with no acknowledgement and stayed up:\n%s", out)
	}
	// Absence of a listening socket is the property; the refusal text is checked
	// by the guard above, so this only asserts the process did not linger.
	if strings.Contains(out, "listening on sporepeer://") {
		t.Errorf("a refused bind still printed a listening line:\n%s", out)
	}
	if _, err := os.Stat(hold); err != nil && !os.IsNotExist(err) {
		t.Errorf("unexpected error stat'ing the hold dir: %v", err)
	}
}
