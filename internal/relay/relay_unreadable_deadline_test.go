package relay

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestRelayRefusesAPresentButUnreadableBurnDeadline: a sender that asked for a
// burn and mistyped the value must not be silently upgraded to the relay's
// default 24-hour hold.
//
// MEASURED 2026-12-20 at d3c94e64 through the real Handler() over a fresh
// Memory store, with X-Relay-Dest pointing at an allowlisted mailbox:
//
//	X-Burn-Deadline      status  held  deadline
//	"not-a-number"       202     yes   now+24h   THE DEFECT
//	"12x"                202     yes   now+24h   THE DEFECT
//	"0"                  202     yes   1970      (honoured, reaped)
//	"-5"                 202     yes   1970      (honoured, reaped)
//
// The mailbox's own push handler was repaired for exactly this at 7b82dd2. The
// relay is the OTHER surface that terminates a sender's header, and a body it
// holds is read back by PullFromRelay and forwarded onward, so a header refused
// at the mailbox but swallowed here still produced a held ciphertext with the
// wrong lifetime.
func TestRelayRefusesAPresentButUnreadableBurnDeadline(t *testing.T) {
	for _, hdr := range []string{"not-a-number", "12x", "1.5", "  "} {
		t.Run(hdr, func(t *testing.T) {
			r, srv := newRelay(t, "", "http://127.0.0.1:1")
			body := "unreadable-deadline"
			_, cidHex := mustCID(body)

			req, _ := http.NewRequest(http.MethodPost,
				srv.URL+"/relay/"+cidHex, bytes.NewReader([]byte(body)))
			req.Header.Set("X-Relay-Dest", "http://127.0.0.1:1")
			req.Header.Set("X-Burn-Deadline", hdr)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()

			if res.StatusCode != http.StatusBadRequest {
				t.Fatalf("X-Burn-Deadline %q accepted with %d; want 400 — the "+
					"relay took a request it could not read and substituted its "+
					"own default hold", hdr, res.StatusCode)
			}
			if r.Len() != 0 {
				t.Fatalf("a body was HELD (%d) after a 400; the refusal must not "+
					"leave ciphertext with a lifetime nobody asked for", r.Len())
			}
		})
	}
}

// TestRelayStillHonoursEveryReadableDeadline: the negative half. A refusal that
// also refused good values would satisfy the arm above while breaking the
// protocol.
func TestRelayStillHonoursEveryReadableDeadline(t *testing.T) {
	r, srv := newRelay(t, "", "http://127.0.0.1:1")
	body := "readable-deadline"
	c, cidHex := mustCID(body)

	want := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	req, _ := http.NewRequest(http.MethodPost,
		srv.URL+"/relay/"+cidHex, bytes.NewReader([]byte(body)))
	req.Header.Set("X-Relay-Dest", "http://127.0.0.1:1")
	req.Header.Set("X-Burn-Deadline",
		strconv.FormatInt(want.Unix(), 10))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("a readable deadline was refused with %d; want 202",
			res.StatusCode)
	}
	r.mu.Lock()
	p := r.pending[c]
	r.mu.Unlock()
	if p == nil {
		t.Fatal("an accepted push held nothing")
	}
	if !p.deadline.Equal(want) {
		t.Fatalf("deadline = %v, want the sender's own %v — a relay that "+
			"accepts a value and stores a different one is the same defect in "+
			"the other direction", p.deadline, want)
	}
}

// TestRelayAbsentDeadlineTakesTheDocumentedDefault: ABSENT is not unreadable.
// The Store contract says no header means no deadline asked for, and the relay's
// own documented default hold is 24h; charging an absent header as a refusal
// would break every producer that does not set one.
func TestRelayAbsentDeadlineTakesTheDocumentedDefault(t *testing.T) {
	r, srv := newRelay(t, "", "http://127.0.0.1:1")
	body := "absent-deadline"
	c, cidHex := mustCID(body)

	before := time.Now()
	req, _ := http.NewRequest(http.MethodPost,
		srv.URL+"/relay/"+cidHex, bytes.NewReader([]byte(body)))
	req.Header.Set("X-Relay-Dest", "http://127.0.0.1:1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("a push with NO X-Burn-Deadline was refused with %d; want 202",
			res.StatusCode)
	}
	r.mu.Lock()
	p := r.pending[c]
	r.mu.Unlock()
	if p == nil {
		t.Fatal("an accepted push held nothing")
	}
	lo, hi := before.Add(defaultRetention-time.Minute),
		time.Now().Add(defaultRetention+time.Minute)
	if p.deadline.Before(lo) || p.deadline.After(hi) {
		t.Fatalf("default deadline = %v, want about now+%v", p.deadline,
			defaultRetention)
	}
}

// TestRelayStillHonoursAnEpochDeadline: "0" parses, so it has always meant the
// epoch and is reaped at once. Pinned because the refusal above must not be
// implemented by rejecting every non-future value.
func TestRelayStillHonoursAnEpochDeadline(t *testing.T) {
	r, srv := newRelay(t, "", "http://127.0.0.1:1")
	body := "epoch-deadline"
	c, cidHex := mustCID(body)

	req, _ := http.NewRequest(http.MethodPost,
		srv.URL+"/relay/"+cidHex, bytes.NewReader([]byte(body)))
	req.Header.Set("X-Relay-Dest", "http://127.0.0.1:1")
	req.Header.Set("X-Burn-Deadline", "0")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("X-Burn-Deadline: 0 refused with %d; want 202", res.StatusCode)
	}
	r.mu.Lock()
	p := r.pending[c]
	r.mu.Unlock()
	if p == nil {
		t.Fatal("an accepted push held nothing")
	}
	if p.deadline.Year() > 1971 {
		t.Fatalf("X-Burn-Deadline: 0 stored deadline %v; want the epoch",
			p.deadline)
	}
}

// -------------------------------------------------------- NEGATIVE CONTROL --

// preFixRelayDeadlineSHA is the literal blob id of internal/relay/relay.go
// BEFORE this fix. NEVER `HEAD:` -- once committed, HEAD:path resolves to the
// fix and the control would compare the fix to itself.
const preFixRelayDeadlineSHA = "d3c94e647eb2cb506e80ebf913e95e02a41f02ff"

// TestThePreFixRelaySwallowedAnUnreadableDeadline is the control. It overlays
// ONLY internal/relay/relay.go with its pinned pre-fix body, because this fix
// adds no symbol the test package names -- overlaying anything that declares a
// name used above would be a build error, not a control.
func TestThePreFixRelaySwallowedAnUnreadableDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}

	out, catErr := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixRelayDeadlineSHA).Output()
	if catErr != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v",
			preFixRelayDeadlineSHA, catErr)
	}
	source := string(out)
	// Pin the ARTIFACT, not the topic. The blob must BE the pre-fix body: it
	// must still parse the header with the swallowing `perr == nil` shape, and
	// must not yet carry the refusal.
	if !strings.Contains(source, "perr == nil {") {
		t.Fatalf("the pinned blob does not carry the swallowing parse, so it is "+
			"not the pre-fix body (blob %s)", preFixRelayDeadlineSHA)
	}
	if strings.Contains(source, "X-Burn-Deadline is not integer unix seconds") {
		t.Fatalf("the pinned blob already refuses the unreadable header, so this "+
			"control would measure nothing (blob %s)", preFixRelayDeadlineSHA)
	}

	work := t.TempDir()
	dest := filepath.Join(work, "relay.go")
	if err := os.WriteFile(dest, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix relay.go: %v", err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{
		"Replace": {
			filepath.Join(root, "internal", "relay", "relay.go"): dest,
		},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/relay/",
		"-run", "^TestRelayRefusesAPresentButUnreadableBurnDeadline$",
		"-count=1", "-overlay", overlayPath)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the pre-fix relay PASSED the guard, so the guard does not "+
			"measure the defect:\n%s", text)
	}
	// A build failure would also be a non-zero exit and would mean the
	// subprocess measured nothing.
	if strings.Contains(text, "[build failed]") ||
		strings.Contains(text, "undefined:") {
		t.Fatalf("the control died of a build error instead of biting by value, "+
			"so it measured nothing:\n%s", text)
	}
	if !strings.Contains(text, "substituted its own default hold") {
		t.Fatalf("the pre-fix relay failed, but not on this guard's own "+
			"assertion, so the cause is unproven:\n%s", text)
	}
}
