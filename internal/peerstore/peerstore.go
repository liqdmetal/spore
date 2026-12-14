// Package peerstore is the Go side of the spore-peer transport
// (docs/WIRE_SPEC.md §5): a TCP client that fetches ECDH-encrypted bodies
// directly from a peer's own node by CID — the no-mailbox, no-relay delivery
// path. Clean-room, BSD-3; the protocol is a 4-byte LE length-prefixed JSON
// request and a status-byte response frame:
//
//	frame  = uint32 LE length || payload        (length capped at 64 MiB)
//	request  = JSON {"cid": "<64 hex>"}
//	ok       = 0x00 || body        (sha256(body) MUST == cid)
//	error    = 0x01 || ASCII error ("404 not found", "400 bad cid",
//	                                "500 cid mismatch")
//
// Status-byte dispatch only — never content sniffing (audit H4): a ciphertext
// body may legitimately start with ASCII '4' or '5'.
package peerstore

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/liqdmetal/spore/internal/store"
)

const (
	maxFrame = 64 << 20 // 64 MiB, same cap as the reference serve
	dialTO   = 10 * time.Second
	ioTO     = 2 * time.Minute
)

var (
	ErrMismatch    = errors.New("peerstore: body sha256 != cid")
	ErrUnsupported = errors.New("peerstore: peer transport is receive-only (the sender must run `spore-peer serve` on their own node)")
)

// putRequestOverhead is the fixed-size part of a put request: the JSON keys and
// the 64-character hex CID, excluding the hex-encoded body (two characters per
// body byte). Derived from the format string itself so it cannot drift from the
// literal in Put.
var putRequestOverhead = len(`{"put":{"cid":"`) + 64 + len(`","body":"`) + len(`"}}`)

// Frame request/response framing used by the spore-peer JSON subset. Both
// sides use it: the client to send requests and read responses, the server
// (SporePeerStore) to serve bodies from its own hold.
func frameBytes(payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(out, uint32(len(payload)))
	copy(out[4:], payload)
	return out
}

// Fetch requests the body for cid from the peer at addr and returns it after
// verifying sha256(body) == cid. Errors map the reference status codes to
// store sentinels where they exist (404 -> store.ErrNotFound).
func Fetch(ctx context.Context, addr string, cid [32]byte) ([]byte, error) {
	req := []byte(`{"cid":"` + hex.EncodeToString(cid[:]) + `"}`)
	d := net.Dialer{Timeout: dialTO}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("peerstore: dial %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ioTO))

	if _, err := conn.Write(frameBytes(req)); err != nil {
		return nil, fmt.Errorf("peerstore: write request: %w", err)
	}
	payload, err := readFrame(conn)
	if err != nil {
		return nil, err
	}
	// classifyWithLegacyFallback adds the WIRE_SPEC §5 old-server tolerance:
	// a raw-body response (no status byte) is accepted when the whole payload
	// hashes to the requested CID. New-style status-byte servers behave
	// exactly as before.
	return classifyWithLegacyFallback(payload, cid)
}

// Put sends the body for cid to the peer at addr. The peer stores the body
// and confirms receipt with a response frame. Errors map the reference status
// codes to store sentinels where they exist.
//
// TWO LIMITS, and the client owns both.
//
// The request is JSON with the body hex-encoded, so it is 2n + 92 bytes for an
// n-byte body (92 = the two key fragments, the 64-character hex CID and the
// closing braces; putRequestOverhead derives it from the same literal Put uses),
// and the server reads requests with maxRequestFrame (4 KiB) although it
// advertises put bodies up to maxPeerBodyBytes (20 MiB). Measuring the request
// BEFORE dialing is the only way to tell an operator why their push failed: the
// server's own refusal is the generic "400 bad request", which names nothing.
// The hex encoding is what makes this bite early, and it is stated here rather
// than left to be rediscovered.
//
// THE CEILING IS 2002 BYTES AND IT IS MEASURED, NOT DERIVED. This comment stated
// an overhead sixteen bytes larger until 2026-12-13, which would have sized a
// caller's buffer at the wrong body length. The retired figure is deliberately
// not reproduced here: a comment that states two numbers states neither, and the
// pin below forbids the old digits anywhere in this file so the prose cannot
// quietly re-acquire them. Driven against this package's own server, where a
// body that is too large is refused before the dial and one that fits reaches
// the store:
//
//	body 2002 bytes -> accepted
//	body 2003 bytes -> refused, "too large to put"
//
// pinned by the_put_size_ceiling_is_measured_test.go, which also requires this
// sentence's number to equal putRequestOverhead so the prose cannot drift again.
func Put(ctx context.Context, addr string, cid [32]byte, body []byte) error {
	encoded := make([]byte, hex.EncodedLen(len(body)))
	hex.Encode(encoded, body)
	// The outer closing brace was missing here until this build: the literal
	// opened two and closed one, so the request was not JSON at all and every
	// push failed against this package's own server.
	req := []byte(`{"put":{"cid":"` + hex.EncodeToString(cid[:]) + `","body":"` + string(encoded) + `"}}`)
	// Refuse a body the server cannot possibly read, before the dial, naming the
	// limit. maxRequestFrame is the server's read cap on the whole request.
	if len(req) > maxRequestFrame {
		return fmt.Errorf("peerstore: body of %d bytes is too large to put: it "+
			"serializes to a %d-byte request (hex encoding doubles it) and the "+
			"peer reads at most %d bytes per request frame; the largest body a put "+
			"can carry is about %d bytes",
			len(body), len(req), maxRequestFrame, (maxRequestFrame-putRequestOverhead)/2)
	}
	d := net.Dialer{Timeout: dialTO}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("peerstore: dial %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ioTO))

	if _, err := conn.Write(frameBytes(req)); err != nil {
		return fmt.Errorf("peerstore: write request: %w", err)
	}
	payload, err := readFrame(conn)
	if err != nil {
		return err
	}
	// A put response carries an ACKNOWLEDGEMENT, not the content, so it is
	// dispatched by classifyPutAck and NOT by the fetch classifier. Running the
	// fetch classifier here hashed the server's 0x00||"ok" ack against the
	// body's CID, which can never match: every put that got past the malformed
	// JSON was then reported as "body sha256 != cid".
	if err := classifyPutAck(payload); err != nil {
		return fmt.Errorf("peerstore: put failed: %w", err)
	}
	return nil
}

// classifyPutAck dispatches a put response: status byte, then the error text.
//
// There is deliberately NO integrity check here, and the reason is the whole
// point of the function. A FETCH response carries the content, so its body must
// hash to the requested CID (T6, content addressing). A PUT response carries an
// acknowledgement — the server's 0x00 frame has body "ok", not a copy of what
// was stored — so there is nothing here to hash a CID against. Applying the
// fetch rule to it is a category error whose only possible outcome is a false
// failure, which is exactly what it produced.
//
// The legacy WIRE_SPEC §5 tolerance is absent here on purpose: it exists because
// an old server replies to a FETCH with the raw body and no status byte. A put
// ack with no status byte has no defined meaning, so inventing one would be
// worse than refusing it.
func classifyPutAck(payload []byte) error {
	if len(payload) == 0 {
		return errors.New("peerstore: empty response frame")
	}
	switch payload[0] {
	case 0x00:
		return nil
	case 0x01:
		msg := string(payload[1:])
		switch msg {
		case "404 not found":
			return store.ErrNotFound
		case "410 gone":
			return store.ErrExpired
		}
		return fmt.Errorf("peerstore: peer: %s", msg)
	default:
		return fmt.Errorf("peerstore: unknown status byte 0x%02x", payload[0])
	}
}

// classify is the pure response-dispatch: status byte, then integrity.
// Extracted so fuzzing can drive it without sockets (audit H4 — a ciphertext
// body may legitimately start with ASCII '4' or '5'; only the status byte
// decides).
func classify(payload []byte, cid [32]byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, errors.New("peerstore: empty response frame")
	}
	switch payload[0] {
	case 0x00:
		body := payload[1:]
		if sha256.Sum256(body) != cid {
			return nil, ErrMismatch
		}
		return body, nil
	case 0x01:
		msg := string(payload[1:])
		switch msg {
		case "404 not found":
			return nil, store.ErrNotFound
		case "410 gone":
			return nil, store.ErrExpired
		}
		return nil, fmt.Errorf("peerstore: peer: %s", msg)
	default:
		return nil, fmt.Errorf("peerstore: unknown status byte 0x%02x", payload[0])
	}
}

// readFrame reads one length-prefixed frame, growing the buffer as bytes
// actually arrive (bounded by maxFrame). A hostile server's oversized or lying
// length prefix therefore costs a 4-byte read, not a maxFrame pre-allocation.
func readFrame(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("peerstore: read length: %w", err)
	}
	n := binary.LittleEndian.Uint32(lenBuf[:])
	if n == 0 || n > maxFrame {
		return nil, fmt.Errorf("peerstore: bad frame length %d", n)
	}
	buf := make([]byte, 0, 4096)
	for len(buf) < int(n) {
		want := min(int(n)-len(buf), 32<<10)
		chunk := make([]byte, want)
		read, err := io.ReadFull(r, chunk)
		buf = append(buf, chunk[:read]...)
		if err != nil {
			return nil, fmt.Errorf("peerstore: read payload: %w", err)
		}
	}
	return buf, nil
}

// PeerStore adapts Fetch to the store.Store seam so a `-store peer://host:port`
// body store can be used by E2 receivers whose sender serves from their own
// node. Writes are explicitly unsupported: the peer transport has no push in
// the JSON subset — the sender's node serves, the receiver fetches.
type PeerStore struct {
	Addr string
}

func (s *PeerStore) Put([32]byte, []byte, time.Time) error { return ErrUnsupported }
func (s *PeerStore) Get(cid [32]byte) ([]byte, error) {
	return Fetch(context.Background(), s.Addr, cid)
}
func (s *PeerStore) Delete([32]byte) error { return ErrUnsupported }
func (s *PeerStore) Reap(time.Time) int    { return 0 }
func (s *PeerStore) Len() int              { return 0 }
