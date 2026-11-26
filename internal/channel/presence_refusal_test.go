package channel

// The HTTP presence surface answered 200 OK for every refusal the box made.
//
// MEASURED 2026-11-29 through BoxRoutes with MaxAddrLen=4: a POST /presence for
// addr "toolongaddr" answered 200 OK and the box stored nothing. The caller
// believed it was present in the room while no peer could see it, and had no
// way to learn otherwise from the wire.
//
// Presence is how peers discover each other on a rendezvous box, so a dropped
// heartbeat is not cosmetic: the user is invisible to everyone in the room.
// `Heartbeat` already returned a reason after the previous change, but the
// handler discarded it and wrote 200 unconditionally -- a correct predicate
// with a caller that throws its verdict away, which is the same defect shape as
// a guard nothing consults.
//
// There are three refusals and they mean different things to a caller, so they
// get different statuses rather than one blanket error:
//
//	addr or name out of bounds   400  the caller must fix what it sent
//	room limit / presence limit  429  the box is full; retry later
//
// The deliberate carve-out is pinned too: a heartbeat for an EXISTING member is
// answered nil even at the presence cap, because the cap bounds NEW identities
// and a full room must not evict or refuse the people already in it.
//
// Every arm below drives the HTTP surface, so this file compiles on the pre-fix
// tree as well -- the guards fail there BY VALUE (a 200 where a 400 is owed),
// never by a missing symbol. That is what makes the negative control a
// measurement rather than a compile error.

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func presenceBox(t *testing.T, cfg BoxConfig) (*Box, *httptest.Server) {
	t.Helper()
	cfg.LineTTL = time.Minute
	cfg.PresenceTTL = time.Hour
	cfg.ReapEvery = time.Hour
	cfg.MaxLines = 100
	b, srv, _ := countingServer(t, cfg)
	return b, srv
}

// GUARD 1 -- an addr the box will not store must not answer 200.
func TestGuard_RefusedPresenceAddrIsNotReportedAsSuccess(t *testing.T) {
	b, srv := presenceBox(t, BoxConfig{MaxAddrLen: 4})

	status := postJSON(t, srv, "/presence",
		map[string]any{"channel": "#room", "addr": "toolongaddr"})

	if stored := b.Online("#room"); len(stored) != 0 {
		t.Fatalf("a refused addr was stored anyway: %v", stored)
	}
	if status == http.StatusOK {
		t.Fatalf("a refused heartbeat answered 200 OK; the caller believes it " +
			"is present while no peer can see it")
	}
	if status != http.StatusBadRequest {
		t.Fatalf("refused addr status = %d, want 400 (the caller sent an addr "+
			"outside the box's bound)", status)
	}
	t.Logf("refused addr answered %d and stored nothing", status)
}

// GUARD 2 -- a full box answers 429, not success, and creates no room.
func TestGuard_RoomLimitIsReportedAsTooManyRequests(t *testing.T) {
	b, srv := presenceBox(t, BoxConfig{MaxRooms: 1})

	first := postJSON(t, srv, "/presence",
		map[string]any{"channel": "#a", "addr": "alice"})
	if first != http.StatusOK {
		t.Fatalf("the first room was refused (%d); the arm cannot test the "+
			"second", first)
	}

	status := postJSON(t, srv, "/presence",
		map[string]any{"channel": "#b", "addr": "alice"})

	if got := b.Online("#b"); len(got) != 0 {
		t.Fatalf("the room limit was exceeded and a room was created anyway: %v",
			got)
	}
	if status == http.StatusOK {
		t.Fatalf("a heartbeat refused by the room limit answered 200 OK")
	}
	if status != http.StatusTooManyRequests {
		t.Fatalf("room-limit status = %d, want 429 (the box is full, not the "+
			"caller's mistake)", status)
	}
	t.Logf("room limit answered %d", status)
}

// GUARD 3 -- the presence cap answers 429 and the identity is not added.
func TestGuard_PresenceLimitIsReportedAsTooManyRequests(t *testing.T) {
	b, srv := presenceBox(t, BoxConfig{MaxPresence: 1})

	first := postJSON(t, srv, "/presence",
		map[string]any{"channel": "#r", "addr": "alice"})
	if first != http.StatusOK {
		t.Fatalf("the first member was refused (%d)", first)
	}

	status := postJSON(t, srv, "/presence",
		map[string]any{"channel": "#r", "addr": "bob"})

	online := b.Online("#r")
	if len(online) != 1 || online[0] != "alice" {
		t.Fatalf("presence cap: online = %v, want exactly [alice]", online)
	}
	if status == http.StatusOK {
		t.Fatalf("a heartbeat refused by the presence cap answered 200 OK, so " +
			"bob believes it is in the room")
	}
	if status != http.StatusTooManyRequests {
		t.Fatalf("presence-limit status = %d, want 429", status)
	}
	t.Logf("presence cap answered %d, online kept %v", status, online)
}

// GUARD 4 -- an unbounded channel name is the caller's error, not the box's.
func TestGuard_OversizedNameIsReportedAsBadRequest(t *testing.T) {
	b, srv := presenceBox(t, BoxConfig{MaxNameLen: 4})

	status := postJSON(t, srv, "/presence",
		map[string]any{"channel": "#toolongname", "addr": "alice"})

	if got := b.Online("#toolongname"); len(got) != 0 {
		t.Fatalf("an oversized name created a room with %d entries", len(got))
	}
	if status == http.StatusOK {
		t.Fatalf("an oversized channel name answered 200 OK")
	}
	if status != http.StatusBadRequest {
		t.Fatalf("oversized-name status = %d, want 400", status)
	}
}

// CONTROL 1 -- a heartbeat for an EXISTING member is answered even at the cap.
//
// This is the documented carve-out, and it must hold on BOTH trees: the fix
// must not turn a full room into a room that locks out the people in it.
func TestControl_ExistingMemberRefreshesAtThePresenceCap(t *testing.T) {
	b, srv := presenceBox(t, BoxConfig{MaxPresence: 1})

	if s := postJSON(t, srv, "/presence",
		map[string]any{"channel": "#r", "addr": "alice"}); s != http.StatusOK {
		t.Fatalf("first member status = %d", s)
	}
	// The room is now at its cap; alice is already in it.
	if s := postJSON(t, srv, "/presence",
		map[string]any{"channel": "#r", "addr": "alice"}); s != http.StatusOK {
		t.Fatalf("an existing member's refresh was refused (%d) at the presence "+
			"cap; the cap must bound NEW identities only", s)
	}
	if online := b.Online("#r"); len(online) != 1 || online[0] != "alice" {
		t.Fatalf("refresh changed membership: %v", online)
	}
}

// CONTROL 2 -- ordinary presence still works and is kept.
func TestControl_OrdinaryPresenceStillAccepts(t *testing.T) {
	b, srv := presenceBox(t, BoxConfig{})

	if s := postJSON(t, srv, "/presence",
		map[string]any{"channel": "#room", "addr": "alice"}); s != http.StatusOK {
		t.Fatalf("ordinary presence status = %d, want 200", s)
	}
	if online := b.Online("#room"); len(online) != 1 || online[0] != "alice" {
		t.Fatalf("ordinary addr not kept: %v", online)
	}
}

// CONTROL 3 -- an addr exactly AT the bound is accepted.
//
// The fix must refuse what is outside the bound, not what is at it; an off-by-one
// here would lock out any identity whose length equals the configured maximum.
func TestControl_AddrExactlyAtTheBoundIsAccepted(t *testing.T) {
	b, srv := presenceBox(t, BoxConfig{MaxAddrLen: 4})

	if s := postJSON(t, srv, "/presence",
		map[string]any{"channel": "#r", "addr": "abcd"}); s != http.StatusOK {
		t.Fatalf("an addr exactly at MaxAddrLen was refused (%d); the bound is "+
			"inclusive", s)
	}
	if online := b.Online("#r"); len(online) != 1 || online[0] != "abcd" {
		t.Fatalf("at-bound addr not kept: %v", online)
	}
}
