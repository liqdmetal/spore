package main

// `spore web -token` was ADVERTISED on every data route and ENFORCED on none.
//
// MEASURED BEFORE THE FIX, on the real binary:
//
//	spore web -listen 0.0.0.0:18778 -token SECRET123
//	  POST /line   -> 200, stored {"sender":"anon-attacker",...}
//	  GET  /lines  -> 200, returned it
//	with no Authorization header at all.
//
// CheckBind demanded that token for the non-loopback bind, so the operator was
// told the surface was protected while the only code enforcing it sat inside
// `if *wrc != "" && *allowSpend` — the wallet-proxy branch. A loopback bind with
// a token was equally unprotected, so this file can pin the gate on loopback
// without needing a real interface: the flag is enforced or the flag is a lie.
//
// This is this repo's halt-flag-nobody-consults defect with a shared secret in
// the role of the flag: the guard exists, is documented, and nothing consults
// it.
//
// THE GUARDS measure the CONSEQUENCE, not just the status code. A 401 is only
// worth pinning if the same request is served without it, so every arm proves
// both directions: unauthenticated is refused AND the data it would have written
// did not land AND the correct token makes it succeed. A gate that refused
// everything would pass a status-code-only guard while breaking the product.
//
// THE CONTROL is the static app shell: `/`, `/chat` and `/index.html` stay
// readable with no token on purpose, because the browser must load the page
// before it can be asked for one. A "fix" that gated the shell too would make
// the documented browser workflow unreachable rather than protected, and this
// control fails if that line is crossed.

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// webTokenServer starts `spore web` on a loopback port and returns its base URL
// plus a stop function. Readiness is proven by dialing the port, never by
// sleeping for a guessed duration: a fixed sleep is the classic reason a
// green suite hides a server that never came up.
func webTokenServer(t *testing.T, token string) (base string, stop func()) {
	t.Helper()
	bin := buildSporeBinary(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving a port: %v", err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port)
	ln.Close()

	args := []string{"web", "-listen", addr}
	if token != "" {
		args = append(args, "-token", token)
	}
	cmd := exec.Command(bin, args...)
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting spore web: %v", err)
	}

	stopped := false
	stopFn := func() {
		if stopped {
			return
		}
		stopped = true
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}

	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return "http://" + addr, stopFn
		}
		time.Sleep(50 * time.Millisecond)
	}
	stopFn()
	t.Fatalf("spore web never accepted a connection on %s within 25s; output:\n%s", addr, out.String())
	return "", stopFn
}

// do issues one request and returns status + body.
func doWeb(t *testing.T, method, url, token string, body string) (int, string) {
	t.Helper()
	var rdr *strings.Reader
	if body == "" {
		rdr = strings.NewReader("")
	} else {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("building request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			b.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	return resp.StatusCode, b.String()
}

const webTestSecret = "SECRET123"

// TestWebTokenIsEnforcedOnEveryDataRoute is the primary guard: each data route
// must refuse an unauthenticated request AND serve the same request once the
// bearer token is presented.
func TestWebTokenIsEnforcedOnEveryDataRoute(t *testing.T) {
	base, stop := webTokenServer(t, webTestSecret)
	defer stop()

	const dist = "anon-attacker"
	postLine := `{"channel":"ops","sender":"` + dist + `","private":false,"data":"aGVsbG8="}`

	// --- direction 1: unauthenticated is REFUSED ---
	for _, tc := range []struct{ method, path, body string }{
		{"POST", "/line", postLine},
		{"GET", "/lines?channel=ops", ""},
		{"POST", "/presence", `{"channel":"ops","addr":"` + dist + `"}`},
		{"GET", "/online?channel=ops", ""},
	} {
		code, body := doWeb(t, tc.method, base+tc.path, "", tc.body)
		if code != http.StatusUnauthorized {
			t.Errorf("%s %s without a token = %d, want 401; body: %s",
				tc.method, tc.path, code, trunc(body, 200))
		}
		if strings.Contains(body, dist) {
			t.Errorf("%s %s without a token LEAKED the payload: %s",
				tc.method, tc.path, trunc(body, 200))
		}
	}

	// The refused POST must not have stored a line: a 401 that still wrote the
	// data would satisfy a status-code-only guard while leaking exactly what the
	// gate exists to protect.
	if code, body := doWeb(t, "GET", base+"/lines?channel=ops", webTestSecret, ""); code != http.StatusOK {
		t.Fatalf("GET /lines with a token = %d, want 200; body: %s", code, trunc(body, 200))
	} else if strings.Contains(body, dist) {
		t.Errorf("the unauthenticated POST /line was REFUSED but still stored: %s", trunc(body, 200))
	}

	// --- direction 2: the SAME requests succeed with the token ---
	if code, body := doWeb(t, "POST", base+"/line", webTestSecret, postLine); code != http.StatusOK {
		t.Errorf("POST /line with a token = %d, want 200; body: %s", code, trunc(body, 200))
	}
	code, body := doWeb(t, "GET", base+"/lines?channel=ops", webTestSecret, "")
	if code != http.StatusOK {
		t.Fatalf("GET /lines with a token = %d, want 200", code)
	}
	if !strings.Contains(body, dist) {
		t.Errorf("authenticated POST /line did not round-trip; /lines = %s", trunc(body, 300))
	}
	if code, _ := doWeb(t, "POST", base+"/presence", webTestSecret, `{"channel":"ops","addr":"monitor"}`); code != http.StatusOK {
		t.Errorf("POST /presence with a token = %d, want 200", code)
	}
	if code, _ := doWeb(t, "GET", base+"/online?channel=ops", webTestSecret, ""); code != http.StatusOK {
		t.Errorf("GET /online with a token = %d, want 200", code)
	}
}

// TestWebTokenRefusesAWrongToken pins that the gate compares the secret rather
// than merely requiring the header to exist.
func TestWebTokenRefusesAWrongToken(t *testing.T) {
	base, stop := webTokenServer(t, webTestSecret)
	defer stop()

	for _, wrong := range []string{"SECRET124", "secret123", ""} {
		if wrong == "" {
			continue
		}
		if code, body := doWeb(t, "GET", base+"/lines?channel=ops", wrong, ""); code != http.StatusUnauthorized {
			t.Errorf("GET /lines with token %q = %d, want 401; body: %s",
				wrong, code, trunc(body, 200))
		}
	}
	// A header that is not a bearer token must be refused too: `Authorization:
	// Bearer` with nothing after it is not a credential.
	req, err := http.NewRequest("GET", base+"/lines?channel=ops", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer ")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /lines with a bare 'Bearer ' = %d, want 401", resp.StatusCode)
	}
}

// TestWebTokenGateServesTheShellWithoutAToken is the CONTROL, not a guard: the
// static app shell must stay readable so the browser can load the page and ask
// for the token. It passes on the pre-fix tree too — which is the point, since
// it bounds the repair from the other side.
func TestWebTokenGateServesTheShellWithoutAToken(t *testing.T) {
	base, stop := webTokenServer(t, webTestSecret)
	defer stop()

	for _, path := range []string{"/", "/chat", "/index.html"} {
		code, body := doWeb(t, "GET", base+path, "", "")
		if code != http.StatusOK {
			t.Errorf("GET %s with no token = %d, want 200: the shell must stay readable "+
				"or the documented browser workflow is unreachable", path, code)
		}
		if !strings.Contains(strings.ToLower(body), "<html") && !strings.Contains(body, "function") {
			t.Errorf("GET %s returned 200 but not the app shell: %s", path, trunc(body, 160))
		}
	}
}

// TestWebWithoutTokenStillServesLoopback is the other control: a loopback bind
// with no -token at all must be untouched, or the guard above could be satisfied
// by a server that gates everything unconditionally.
func TestWebWithoutTokenStillServesLoopback(t *testing.T) {
	base, stop := webTokenServer(t, "")
	defer stop()

	if code, body := doWeb(t, "POST", base+"/line", "", `{"channel":"ops","sender":"me","data":"aGVsbG8="}`); code != http.StatusOK {
		t.Errorf("POST /line on a tokenless loopback bind = %d, want 200; body: %s",
			code, trunc(body, 200))
	}
	if code, _ := doWeb(t, "GET", base+"/lines?channel=ops", "", ""); code != http.StatusOK {
		t.Errorf("GET /lines on a tokenless loopback bind = %d, want 200", code)
	}
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

var _ = os.Exit
