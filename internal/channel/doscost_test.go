package channel

// Guards for audit M3 / roadmap P2-2: the box's DoS caps must bound the COST of
// serving a request, not only the VALUE it decodes to.
//
// Measured at cfa98ce (the commit before this fix), from the shipped HTTP
// surface, on the pre-fix tree:
//
//	POST /line      body 2,796,266 B, MaxDataLen=4096
//	                -> server READ all 2,796,266 B, then answered 429
//	POST /presence  addr 100,000 B, no addr cap at all
//	                -> server STORED all 100,000 B, answered 200
//	presence at cap 4 rooms x 26 oversized addrs, MaxPresence=512
//	                -> box held 10,400,104 B of presence
//
// So a caller whose line could never be accepted still made the box transfer and
// decode the whole body, and a caller could park ~100 KB of state per presence
// entry inside a cap that only counts entries. The caps were real; the cost they
// were supposed to bound was not.
//
// Each guard below asserts the CONSEQUENCE (bytes the server read, bytes the box
// holds, the status the caller sees), never a symbol this fix introduces, so the
// same file compiles and runs on the pre-fix tree and fails there on arithmetic.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// countingServer wraps a box behind a server that counts bytes pulled off the
// wire. The count is the currency: what the box PAYS to answer, not what it
// chose to keep.
func countingServer(t *testing.T, cfg BoxConfig) (*Box, *httptest.Server, *int64) {
	t.Helper()
	b := NewBox(cfg)
	inner := NewServer(b)
	var read int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = countingReadCloser{rc: r.Body, n: &read}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(func() { srv.Close(); b.Stop() })
	return b, srv, &read
}

type countingReadCloser struct {
	rc io.ReadCloser
	n  *int64
}

func (c countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	*c.n += int64(n)
	return n, err
}

func (c countingReadCloser) Close() error { return c.rc.Close() }

func postJSON(t *testing.T, srv *httptest.Server, path string, v any) int {
	t.Helper()
	payload, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("post %s: %v", path, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// GUARD 1 — an oversized line body is refused before it is read.
//
// Pre-fix: server_read_bytes == len(body), status 429.
// Post-fix: the read stops at the derived ceiling, status 413.
func TestGuard_OversizedLineBodyIsNotReadInFull(t *testing.T) {
	const maxData = 4096
	_, srv, read := countingServer(t, BoxConfig{
		LineTTL: time.Minute, PresenceTTL: time.Minute, ReapEvery: time.Hour,
		MaxLines: 100, MaxDataLen: maxData,
	})

	// 2 MiB of payload, ~500x the cap.
	big := bytes.Repeat([]byte("A"), 2<<20)
	payload, _ := json.Marshal(map[string]any{
		"channel": "#room", "sender": "alice", "private": false, "data": big,
	})

	// Send the literal payload so the byte count is exact.
	resp, err := http.Post(srv.URL+"/line", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if len(payload) < 2<<20 {
		t.Fatalf("harness: payload only %d B, want >= 2 MiB", len(payload))
	}
	// The consequence: the box must not pay for a body it cannot accept.
	// A ceiling derived from the caps cannot legitimately approach the body size.
	if *read >= int64(len(payload)) {
		t.Fatalf("server read the ENTIRE oversized body: read %d of %d B (status %d). "+
			"The DoS cap bounded the decoded value, not the cost of obtaining it.",
			*read, len(payload), resp.StatusCode)
	}
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want %d (413, too large)",
			resp.StatusCode, http.StatusRequestEntityTooLarge)
	}
	t.Logf("read %d of %d B (%.1f%%), status %d", *read, len(payload),
		100*float64(*read)/float64(len(payload)), resp.StatusCode)
}

// GUARD 2 — an oversized presence addr is refused, and stores nothing.
//
// Pre-fix: status 200, the 100 KB addr is stored and returned by Online().
func TestGuard_OversizedPresenceAddrIsRefusedAndStoresNothing(t *testing.T) {
	b, srv, read := countingServer(t, BoxConfig{
		LineTTL: time.Minute, PresenceTTL: time.Hour, ReapEvery: time.Hour,
		MaxLines: 100,
	})

	huge := strings.Repeat("z", 100000) // 100 KB
	status := postJSON(t, srv, "/presence", map[string]any{"channel": "#room", "addr": huge})

	stored := b.Online("#room")
	held := 0
	for _, a := range stored {
		held += len(a)
	}
	if held != 0 {
		t.Fatalf("box holds %d B of presence from a single %d B addr (entries=%d). "+
			"An entry cap that counts entries does not bound bytes.",
			held, len(huge), len(stored))
	}
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized addr status = %d, want %d (413)", status, http.StatusRequestEntityTooLarge)
	}
	t.Logf("100000 B addr refused, held %d B, status %d, read %d B", held, status, *read)
}

// GUARD 3 — the entry cap bounds BYTES, not just entry count.
//
// Pre-fix: 4 rooms x 26 oversized addrs inside MaxPresence=512 held 10,400,104 B.
func TestGuard_PresenceCapBoundsBytes(t *testing.T) {
	b, srv, _ := countingServer(t, BoxConfig{
		LineTTL: time.Minute, PresenceTTL: time.Hour, ReapEvery: time.Hour,
		MaxLines: 100, MaxPresence: 512,
	})

	addr := strings.Repeat("z", 100000)
	for r := 0; r < 4; r++ {
		ch := "#r" + string(rune('a'+r))
		for i := 0; i < 30; i++ {
			a := string(rune('a'+i%26)) + addr
			postJSON(t, srv, "/presence", map[string]any{"channel": ch, "addr": a})
		}
	}

	held, entries := 0, 0
	for r := 0; r < 4; r++ {
		ch := "#r" + string(rune('a'+r))
		for _, a := range b.Online(ch) {
			held += len(a)
			entries++
		}
	}
	// Every identity the box keeps must be inside the bound it advertises.
	// 512 entries x 128 B is the ceiling the config asks for; anything far past
	// it means the cap is counting the wrong thing.
	const ceiling = 512 * 128
	if held > ceiling {
		t.Fatalf("box holds %d B of presence (%d entries) against a %d B ceiling implied by "+
			"MaxPresence=512 x MaxAddrLen=128. The entry cap does not bound bytes.",
			held, entries, ceiling)
	}
	t.Logf("held %d B across %d entries (ceiling %d)", held, entries, ceiling)
}

// GUARD 4 — an oversized channel name is refused on the write path.
//
// Pre-fix: an arbitrarily long name creates a room, since only the ROOM COUNT
// was capped, never the name length.
func TestGuard_OversizedNameDoesNotCreateARoom(t *testing.T) {
	b, srv, _ := countingServer(t, BoxConfig{
		LineTTL: time.Minute, PresenceTTL: time.Hour, ReapEvery: time.Hour,
		MaxLines: 100,
	})

	long := "#" + strings.Repeat("n", 100000)
	postJSON(t, srv, "/presence", map[string]any{"channel": long, "addr": "alice"})

	if got := b.Online(long); len(got) != 0 {
		t.Fatalf("a %d-byte channel name created a room with %d presence entries; "+
			"the name itself was never bounded", len(long), len(got))
	}
	t.Logf("%d-byte channel name created no room", len(long))
}

// CONTROL 1 — normal traffic still works. Must pass on BOTH trees; a control
// that cannot pass pre-fix would make the guards unfalsifiable.
func TestControl_NormalLineStillAccepted(t *testing.T) {
	_, srv, _ := countingServer(t, BoxConfig{
		LineTTL: time.Minute, PresenceTTL: time.Minute, ReapEvery: time.Hour,
		MaxLines: 100, MaxDataLen: 4096,
	})
	status := postJSON(t, srv, "/line", map[string]any{
		"channel": "#room", "sender": "alice", "private": false,
		"data": []byte("hello"),
	})
	if status != http.StatusOK {
		t.Fatalf("normal line status = %d, want 200", status)
	}
}

// CONTROL 2 — normal presence still works, and a small addr is kept.
func TestControl_NormalPresenceStillAccepted(t *testing.T) {
	b, srv, _ := countingServer(t, BoxConfig{
		LineTTL: time.Minute, PresenceTTL: time.Hour, ReapEvery: time.Hour,
		MaxLines: 100,
	})
	status := postJSON(t, srv, "/presence", map[string]any{"channel": "#room", "addr": "alice"})
	if status != http.StatusOK {
		t.Fatalf("normal presence status = %d, want 200", status)
	}
	if got := b.Online("#room"); len(got) != 1 || got[0] != "alice" {
		t.Fatalf("small addr not kept: %v", got)
	}
}

// CONTROL 3 — a line exactly at the data cap is still accepted. The ceiling is
// derived from MaxDataLen, so an off-by-one in the derivation would show up here
// rather than as a mystery refusal in production.
func TestControl_LineAtExactlyTheCapIsAccepted(t *testing.T) {
	_, srv, _ := countingServer(t, BoxConfig{
		LineTTL: time.Minute, PresenceTTL: time.Minute, ReapEvery: time.Hour,
		MaxLines: 100, MaxDataLen: 4096,
	})
	status := postJSON(t, srv, "/line", map[string]any{
		"channel": "#room", "sender": "alice", "private": false,
		"data": bytes.Repeat([]byte("A"), 4096),
	})
	if status != http.StatusOK {
		t.Fatalf("line at exactly MaxDataLen status = %d, want 200; the derived "+
			"body ceiling refuses traffic the data cap allows", status)
	}
}
