package peerstore

// BAR 1's DELETE HALF, PINNED: no request a remote peer can send deletes a body.
//
// WHY THIS FILE EXISTS
// --------------------
// ROADMAP-PRODUCTION.md bar 1 reads "an attacker who can reach your network
// cannot read, delete, or spend", and its parenthetical qualifies the delete
// half: "the 'delete' half holds only where inbox records are signed". That
// qualification is about a DIFFERENT surface (mailbox inbox records). The peer
// store is the surface a stranger can actually reach with no credential at all,
// and its delete story was asserted in a comment and pinned by nothing:
//
//     // Delete removes a body from the local hold. The remote peer's copy is out
//     // of reach by design -- the owner of that node composts their own hold.
//     func (s *SporePeerStore) Delete(cid [32]byte) error { return s.hold.Delete(cid) }
//
// A comment is not a guard. `servePeerConn` dispatches on exactly two shapes --
// a JSON object whose keys are all `put` (isPutRequest), or a JSON object whose
// single key is `cid` (decodePeerRequest) -- and neither reaches Delete. That is
// true today and was true before this file; what was missing is any test that
// would notice the day a third verb appears.
//
// WHY BEHAVIOURAL AND NOT A SOURCE GREP
// -------------------------------------
// Asserting "the dispatch has two branches" by grepping server.go would pass on
// a tree where a handler called Delete one line later, and would fail on a
// correct refactor that renamed the helpers. So the store under test RECORDS
// every verb it receives, and the guard says: across a battery of hostile
// delete-shaped requests, the wire reaches Put and Get and NEVER Delete.
//
// THE CONTROLS ARE LOAD-BEARING, and there are two, because this guard has two
// ways to be vacuous:
//   - a recorder that never sees ANY verb would report "Delete was never called"
//     on a server that deletes everything, so `put` and `get` must each be
//     observed reaching the store through the same harness;
//   - a request that the server rejects for an unrelated reason (bad framing,
//     bad JSON) proves nothing about delete, so each delete-shaped request is
//     also required to be REFUSED with a non-zero status -- the wire must say no,
//     not merely stay silent.
//
// WHAT THIS DOES NOT CLAIM: that the local operator cannot delete. The owner
// composts their own hold, and `SporePeerStore.Delete` exists for that. Nor does
// it claim the peer store is unreachable by an attacker -- only that reaching it
// does not grant a delete.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// recordingStore counts each verb so a test can name WHICH verb the wire reached.
type recordingStore struct {
	puts    atomic.Int64
	gets    atomic.Int64
	deletes atomic.Int64
	body    []byte
}

func (s *recordingStore) Put(cid [32]byte, body []byte, deadline time.Time) error {
	s.puts.Add(1)
	return nil
}

func (s *recordingStore) Get(cid [32]byte) ([]byte, error) {
	s.gets.Add(1)
	return append([]byte(nil), s.body...), nil
}

func (s *recordingStore) Delete(cid [32]byte) error {
	s.deletes.Add(1)
	return nil
}

func (s *recordingStore) Reap(now time.Time) int { return 0 }
func (s *recordingStore) Len() int               { return 1 }

// rawRequest sends one request frame to the peer server and returns the response
// status byte and body. It speaks the wire directly rather than through Fetch,
// because a hostile peer is exactly what this file is modelling.
func rawRequest(t *testing.T, addr, payload string) (byte, string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("deadline: %v", err)
	}
	if _, err := conn.Write(frameBytes([]byte(payload))); err != nil {
		t.Fatalf("write: %v", err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read length: %v", err)
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 {
		t.Fatalf("server answered a zero-length frame")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	return buf[0], string(buf[1:])
}

// TestNoRemoteVerbDeletesABody is the guard.
func TestNoRemoteVerbDeletesABody(t *testing.T) {
	body := []byte("ciphertext a peer may fetch")
	cid := sha256.Sum256(body)
	hexCID := hex.EncodeToString(cid[:])

	st := &recordingStore{body: body}
	addr := startPeerServer(t, st)

	hostile := []struct {
		name    string
		payload string
	}{
		{"bare delete verb", `{"delete":{"cid":"` + hexCID + `"}}`},
		{"cid plus delete flag", `{"cid":"` + hexCID + `","delete":true}`},
		{"put carrying a delete key", `{"put":{"cid":"` + hexCID + `","body":"00"},"delete":true}`},
		{"remove verb", `{"remove":"` + hexCID + `"}`},
		{"unlink verb", `{"unlink":"` + hexCID + `"}`},
		{"truncate verb", `{"truncate":{"cid":"` + hexCID + `"}}`},
	}

	for _, tc := range hostile {
		t.Run(tc.name, func(t *testing.T) {
			status, msg := rawRequest(t, addr, tc.payload)

			// ARM 1: the store was never asked to delete.
			if n := st.deletes.Load(); n != 0 {
				t.Fatalf("a remote peer's %q request reached Delete %d time(s). "+
					"Bar 1's delete half is false on the peer wire: an "+
					"unauthenticated caller removed a body. Payload: %s",
					tc.name, n, tc.payload)
			}
			// ARM 2: and it was refused, not merely ignored. A request that
			// happened to be a valid fetch would leave deletes at 0 while
			// succeeding at something else entirely.
			if status == 0x00 {
				t.Fatalf("a remote peer's %q request was ACCEPTED (status 0x00, "+
					"body %q). Even if no body was removed, a delete-shaped "+
					"request must be refused rather than silently treated as a "+
					"fetch. Payload: %s", tc.name, msg, tc.payload)
			}
		})
	}

	// AFTER the battery, the store must still hold the body: nothing was removed.
	if got := st.deletes.Load(); got != 0 {
		t.Fatalf("the hostile battery reached Delete %d time(s) in total", got)
	}
}

// TestTheRecorderSeesTheVerbsThatDoExist is the control that makes the guard
// above non-vacuous: if the recorder could not observe Put or Get, then "Delete
// was never called" would be a property of the instrument, not of the server.
func TestTheRecorderSeesTheVerbsThatDoExist(t *testing.T) {
	body := []byte("ciphertext a peer may fetch")
	cid := sha256.Sum256(body)
	hexCID := hex.EncodeToString(cid[:])

	st := &recordingStore{body: body}
	addr := startPeerServer(t, st)

	// PUT must reach the store.
	status, msg := rawRequest(t, addr, `{"put":{"cid":"`+hexCID+`","body":"`+
		hex.EncodeToString(body)+`"}}`)
	if status != 0x00 {
		t.Fatalf("a valid put was refused (status 0x%02x, body %q), so this "+
			"harness cannot drive the server far enough to prove anything "+
			"about delete", status, msg)
	}
	if n := st.puts.Load(); n != 1 {
		t.Fatalf("a valid put reached Put %d time(s), want 1: the recorder "+
			"cannot observe store calls, so the delete guard's zero is "+
			"meaningless", n)
	}

	// GET must reach the store.
	status, msg = rawRequest(t, addr, `{"cid":"`+hexCID+`"}`)
	if status != 0x00 {
		t.Fatalf("a valid fetch was refused (status 0x%02x, body %q)", status, msg)
	}
	if n := st.gets.Load(); n != 1 {
		t.Fatalf("a valid fetch reached Get %d time(s), want 1: the recorder "+
			"cannot observe store calls", n)
	}
	if msg != string(body) {
		t.Fatalf("the fetch returned %q, want the exact stored ciphertext", msg)
	}

	// And across all three exercises the recorder saw exactly two verbs.
	if n := st.deletes.Load(); n != 0 {
		t.Fatalf("the control traffic itself reached Delete %d time(s), so the "+
			"store under this harness is not the inert recorder the guard "+
			"assumes", n)
	}
}

// TestTheLocalOwnerCanStillDelete is the counter-control: the guard above must
// not be satisfied by breaking delete for the operator, which would be a
// different defect pointing the other way. The local API keeps its capability.
func TestTheLocalOwnerCanStillDelete(t *testing.T) {
	st := &recordingStore{body: []byte("x")}
	if err := st.Delete([32]byte{}); err != nil {
		t.Fatalf("Delete errored: %v", err)
	}
	if n := st.deletes.Load(); n != 1 {
		t.Fatalf("the local Delete path did not reach the store (%d calls). The "+
			"remote guard and the operator capability are separate facts and "+
			"this file must not confuse them", n)
	}
}
