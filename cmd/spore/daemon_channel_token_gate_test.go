package main

// Two network surfaces refuse a non-loopback bind by telling the operator to
// pass a flag that does not exist.
//
// `spore daemon` and `spore channel` both call safehttp.CheckBind with a
// hardcoded empty token:
//
//	if err := safehttp.CheckBind(*listen, "", "daemon"); err != nil {
//
// CheckBind's contract is "a non-loopback bind requires a non-empty auth token",
// and its refusal quotes the remedy verbatim:
//
//	refusing to listen on 0.0.0.0:19191 — a non-loopback bind exposes this
//	surface to the network and requires an auth token (-token SECRET)
//
// MEASURED ON THE BUILT BINARY BEFORE THIS FIX:
//
//	spore daemon -listen 0.0.0.0:19191 -dir d -priv <hex>
//	  -> "...requires an auth token (-token SECRET)..."   exit 2
//	spore daemon -listen 127.0.0.1:19195 -dir d -priv <hex> -token SECRET
//	  -> "flag provided but not defined: -token"          exit 2
//
// The same for `spore channel -token SECRET`. So the gate is not merely strict:
// it is unreachable. An operator who wants to serve a mailbox or a channel box
// to their own phone over their own network is told to pass a flag the command
// rejects, and the only way forward is to give up — the surface can never cross
// a boundary at all.
//
// That is the "advertised but enforced by nothing" defect inverted: every other
// HTTP surface in this repo (mailbox run, mailbox host, relay run, web, derosim)
// has a -token flag AND enforces it. safehttp.RequireBearer exists for exactly
// this and had one caller. Here the flag is named in an error message and exists
// nowhere.
//
// These tests pin the repair from the outside, on the real binary:
//
//  1. the refusal must name a flag the command actually accepts -- the specific
//     defect, and the arm that is RED on the pre-fix tree;
//  2. with that flag set, the token must be enforced on the data route, not
//     merely advertised;
//  3. CONTROL: a loopback bind with no token must still serve, so a "fix" that
//     demanded a token always would fail here rather than pass (1).

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// probePrivHex is a valid 32-byte scalar for `session.NewFromPriv`. It is a
// throwaway test key, never a real one: nothing here touches a chain.
const probePrivHex = "0101010101010101010101010101010101010101010101010101010101010101"

// freePort returns a currently-free TCP port on loopback.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// flagNamedInRefusal pulls the flag token out of CheckBind's refusal text, so
// the test follows whatever the gate actually said rather than hardcoding it.
//
// The leading dash is PRESERVED. Stripping it turns "-token" into "token", which
// the flag parser reads as a bare positional argument that it happily ignores --
// so the run never reaches the "flag provided but not defined" error this test
// exists to catch. That bug was real here: the first version of this helper
// dropped the dash and both refusal guards PASSED on the pre-fix tree, which is
// a guard that cannot fail.
func flagNamedInRefusal(out string) string {
	for _, field := range strings.Fields(out) {
		// The refusal writes the remedy as "(-token SECRET)", so the field
		// contains "(-" and may carry the argument in the same field.
		if i := strings.Index(field, "(-"); i >= 0 {
			name := field[i+1:] // keep the leading '-'
			if j := strings.IndexAny(name, "),"); j >= 0 {
				name = name[:j]
			}
			return strings.TrimSpace(name)
		}
	}
	return ""
}

// waitForHTTP polls url until it answers with any status, or the deadline.
func waitForHTTP(t *testing.T, url string, limit time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		resp, err := (&http.Client{Timeout: 2 * time.Second}).Get(url)
		if err == nil {
			resp.Body.Close()
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}

// TestDaemonRefusalNamesAFlagThatExists is the primary guard for `daemon`.
//
// The pre-fix tree fails HERE: the refusal is right in form but names -token,
// and passing -token is a flag parse error. Both halves are measured, because
// "the message says -token" alone is not the defect -- the defect is that
// following the message does not work.
func TestDaemonRefusalNamesAFlagThatExists(t *testing.T) {
	bin := buildSporeBinary(t)
	dir := t.TempDir()
	addr := fmt.Sprintf("0.0.0.0:%d", freePort(t))

	// Half 1: the refusal fires and names a flag.
	out, exited := runBounded(t, 25*time.Second, bin,
		"daemon", "-listen", addr, "-dir", dir, "-priv", probePrivHex)
	if !exited {
		t.Fatalf("daemon -listen %s with no token kept SERVING; it must refuse a "+
			"non-loopback bind. Output:\n%s", addr, out)
	}
	if !strings.Contains(out, "refusing to listen") {
		t.Fatalf("daemon did not refuse the non-loopback bind; output:\n%s", out)
	}
	named := flagNamedInRefusal(out)
	if named == "" {
		t.Fatalf("the refusal names no flag at all, so the operator is told to stop "+
			"and given no remedy; output:\n%s", out)
	}
	if !strings.HasPrefix(named, "-") {
		t.Fatalf("the refusal names %q, which is not a flag (no leading dash); an "+
			"operator told to pass that gets a bare positional. Output:\n%s", named, out)
	}

	// Half 2: the flag it names must be accepted by the same command. This is
	// the load-bearing assertion -- pre-fix, passing it is "flag provided but
	// not defined".
	addr2 := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	out2, _ := runBounded(t, 12*time.Second, bin,
		"daemon", "-listen", addr2, "-dir", dir, "-priv", probePrivHex, named, "SECRET")
	if strings.Contains(out2, "flag provided but not defined") {
		t.Fatalf("daemon's refusal tells the operator to pass %s, but %s is not a "+
			"flag this command defines -- the gate is unreachable and the surface can "+
			"never cross a network boundary. Output:\n%s", named, named, out2)
	}
}

// TestChannelRefusalNamesAFlagThatExists is the same guard for `channel`.
func TestChannelRefusalNamesAFlagThatExists(t *testing.T) {
	bin := buildSporeBinary(t)
	addr := fmt.Sprintf("0.0.0.0:%d", freePort(t))

	out, exited := runBounded(t, 25*time.Second, bin, "channel", "-listen", addr)
	if !exited {
		t.Fatalf("channel -listen %s with no token kept SERVING; it must refuse a "+
			"non-loopback bind. Output:\n%s", addr, out)
	}
	if !strings.Contains(out, "refusing to listen") {
		t.Fatalf("channel did not refuse the non-loopback bind; output:\n%s", out)
	}
	named := flagNamedInRefusal(out)
	if named == "" {
		t.Fatalf("the refusal names no flag at all; output:\n%s", out)
	}
	if !strings.HasPrefix(named, "-") {
		t.Fatalf("the refusal names %q, which is not a flag (no leading dash); output:\n%s",
			named, out)
	}

	addr2 := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	out2, _ := runBounded(t, 12*time.Second, bin, "channel", "-listen", addr2, named, "SECRET")
	if strings.Contains(out2, "flag provided but not defined") {
		t.Fatalf("channel's refusal tells the operator to pass %s, but %s is not a "+
			"flag this command defines. Output:\n%s", named, named, out2)
	}
}

// TestChannelTokenIsEnforcedNotAdvertised is the second half of the gate: a token
// the bind gate REQUIRED must actually guard the data route.
//
// This arm lives on `channel`, not `daemon`, and the reason is measured: `daemon`
// starts a chain scanner, announces "mailbox listening", then EXITS when the RPC
// endpoint is unreachable (probed twice -- alive=False within 6s, nothing on
// netstat for the port). There is no live daemon without a chain to point an HTTP
// assertion at. `channel` serves standalone, and both commands share the same
// one-line defect and the same one-line repair, so the enforcement proof sits
// where the surface actually stays up. The daemon arm above still proves the flag
// exists, which is the part that was broken.
func TestChannelTokenIsEnforcedNotAdvertised(t *testing.T) {
	bin := buildSporeBinary(t)
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	proc := startBounded(t, bin, "channel", "-listen", addr, "-token", "SECRET123")

	if !waitForHTTP(t, "http://"+addr+"/lines?channel=probe", 25*time.Second) {
		t.Fatalf("channel with -token never came up on %s; output:\n%s", addr, proc.output())
	}

	// The data route must refuse an unauthenticated request: 401 is the point.
	// Any 2xx would mean the token was advertised and enforced by nothing.
	resp, err := http.Get("http://" + addr + "/lines?channel=probe")
	if err != nil {
		t.Fatalf("GET without token: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("channel served /lines with NO Authorization header: got %d, want 401. "+
			"The -token the bind gate requires is enforced by nothing.", resp.StatusCode)
	}

	// CONTROL: the same route WITH the bearer token must not be a 401, so the
	// guard above cannot be satisfied by a surface that refuses everything.
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/lines?channel=probe", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer SECRET123")
	resp2, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET with token: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode == http.StatusUnauthorized {
		t.Errorf("channel rejected the CORRECT bearer token too (got 401); the auth " +
			"wrapper refuses every request rather than the unauthenticated ones.")
	}
}

// TestChannelLoopbackBindStillWorksWithoutToken is the control for the refusal
// guards: the default path must be untouched, or they could be satisfied by a
// command that can never start at all.
func TestChannelLoopbackBindStillWorksWithoutToken(t *testing.T) {
	bin := buildSporeBinary(t)
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	proc := startBounded(t, bin, "channel", "-listen", addr)

	if !waitForHTTP(t, "http://"+addr+"/lines?channel=probe", 25*time.Second) {
		t.Fatalf("channel on loopback with no token never came up; output:\n%s", proc.output())
	}
	resp, err := http.Get("http://" + addr + "/lines?channel=probe")
	if err != nil {
		t.Fatalf("GET /lines: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("loopback /lines with no token returned %d, want 200: the fix must "+
			"not gate the loopback default", resp.StatusCode)
	}
}

// boundedProc, startBounded and its output() accessor already exist in
// serve_bind_gate_test.go (same package); they are reused here rather than
// redeclared, and they register their own t.Cleanup kill so no listener
// survives a failing run.
