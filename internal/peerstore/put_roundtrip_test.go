package peerstore

// peerstore.Put cannot talk to its own server.
//
// # THE DEFECT, MEASURED
//
// Put builds its request with a string literal that opens two braces and closes
// one:
//
//	`{"put":{"cid":"` + hex.EncodeToString(cid[:]) + `","body":"` + string(encoded) + `"}`
//	                                                                                      ^ one brace
//
// That assembles to `{"put":{"cid":"…","body":"…"}` — malformed JSON. The
// server's own decoder refuses it at the inner key, and the client reports the
// server's reply verbatim.
//
// Measured against a REAL peerstore.Serve over loopback, at every body size
// tried (64 B, 1000 B, 1900 B, 2000 B, 4096 B, 32768 B): ALL returned
// "put failed: peerstore: peer: 400 bad request" and none stored anything. The
// fetch path on the same server, in the same fixture, succeeded — so the failure
// is attributable to the put request, not to the harness.
//
// # WHY NOBODY NOTICED
//
// `peerstore.Put` had ZERO test coverage. Every peerstore test that calls a Put
// calls a store's Put (the local body store), never the network function.
// `cmd/spore-peer put` is the only production caller, so a broken CLI with no
// test is a CLI nobody ran.
//
// This matters to ROADMAP-PRODUCTION bar 3 ("delivery works end-to-end on every
// live chain"): spore-peer's push path is the sender→peer half of a delivery,
// and it was 100% broken rather than the ~1.6% the framing note describes. That
// is the worse shape, because the documented failure mode points attention at
// framing.
//
// # A SECOND, SEPARATE LIMIT IN THE SAME PATH
//
// The server advertises put bodies up to maxPeerBodyBytes (20 MiB) but reads
// requests with maxRequestFrame (4 KiB), and the client hex-encodes the body,
// which doubles it. So no body over ~2001 bytes can ever be pushed, however
// correct the JSON. Today the client sends it anyway and reports the server's
// generic "400 bad request", which names nothing an operator can act on.
//
// These tests are behavioural and reference only symbols that exist at HEAD, so
// they COMPILE on the pre-change tree and fail on behaviour. That distinction is
// deliberate: a test that fails to compile proves nothing about behaviour, and
// that mistake was made once on this lane already.

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/store"
)

// newServeFixture starts a real peerstore.Serve on loopback over a temp disk
// store and returns its address plus the store the test can inspect.
func newServeFixture(t *testing.T) (string, store.Store) {
	t.Helper()
	bodyStore, err := store.NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return startPeerServer(t, bodyStore), bodyStore
}

// putRequestLen is the serialized size of a put request for a body of n bytes,
// stated as arithmetic rather than by calling the production builder: a control
// that measured the builder with the builder would not catch a wrong builder.
//
//	{"put":{"cid":"<64 hex chars>","body":"<2n hex chars>"}}
func putRequestLen(n int) int {
	const overhead = len(`{"put":{"cid":""`) + 64 + len(`,"body":""`) + len(`"}}`)
	return overhead + 2*n
}

// TestPutDeliversABodyToARealServe is the pin for the malformed request.
func TestPutDeliversABodyToARealServe(t *testing.T) {
	addr, bodyStore := newServeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	body := []byte("ratchet-encrypted peer body")
	cid := sha256.Sum256(body)

	if err := Put(ctx, addr, cid, body); err != nil {
		t.Fatalf("Put against this package's own server failed: %v — the request "+
			"it sends opens two braces and closes one, so it is not JSON", err)
	}

	// Delivering means the body is IN the peer's store, not merely that the call
	// returned nil. A fix that swallowed the server's error would satisfy a
	// return-code-only assertion while storing nothing.
	stored, err := bodyStore.Get(cid)
	if err != nil {
		t.Fatalf("Put reported success but the peer's store has no such body: %v", err)
	}
	if sha256.Sum256(stored) != cid {
		t.Fatal("the peer stored a body that does not hash to the CID it was given")
	}
	if string(stored) != string(body) {
		t.Fatalf("the peer stored a different body: %q", stored)
	}
}

// TestControlFetchRoundTripsOnTheSameServer bounds the pin above.
//
// Without it, a put failure could be a broken fixture. The fetch path is the
// covered one, on the identical server, in the identical style: if this passes
// and the put test fails, the difference is the request Put builds.
func TestControlFetchRoundTripsOnTheSameServer(t *testing.T) {
	addr, bodyStore := newServeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	body := []byte("fetchable peer body")
	cid := sha256.Sum256(body)
	if err := bodyStore.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := Fetch(ctx, addr, cid)
	if err != nil {
		t.Fatalf("fetch against the same server failed: %v", err)
	}
	if sha256.Sum256(got) != cid {
		t.Fatal("fetch returned a body that does not hash to the CID")
	}
}

// TestControlASmallBodyFitsTheFrameCap separates the two limits.
//
// The malformed JSON and the request-frame cap are different defects sharing a
// symptom at the client. This control states the arithmetic that tells them
// apart, so a to-be-fixed put of THIS body cannot be a size refusal.
func TestControlASmallBodyFitsTheFrameCap(t *testing.T) {
	small := len("a body small enough to fit")
	if got := putRequestLen(small); got >= maxRequestFrame {
		t.Fatalf("a %d-byte body serializes to %d bytes, at or over the %d-byte "+
			"request cap; this control needs a body that is not size-limited",
			small, got, maxRequestFrame)
	}
	// And the control must be able to SEE a body that does not fit, or it proves
	// nothing about the boundary.
	big := 8192
	if putRequestLen(big) <= maxRequestFrame {
		t.Fatalf("an %d-byte body serializes to %d bytes and would fit the %d-byte "+
			"cap; the size test below would not be testing a limit",
			big, putRequestLen(big), maxRequestFrame)
	}
}

// TestPutSendsTheLargestBodyTheFrameCapAllows pins the boundary from below.
//
// The fix must not simply refuse everything large: the body that DOES fit has to
// be delivered. Without this, "refuse oversize" would be satisfied by a Put that
// refuses all bodies.
func TestPutSendsTheLargestBodyTheFrameCapAllows(t *testing.T) {
	addr, bodyStore := newServeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Largest n with putRequestLen(n) <= maxRequestFrame.
	largest := (maxRequestFrame - (putRequestLen(0))) / 2
	if largest < 256 {
		t.Fatalf("the honest put limit is %d bytes, too small to be worth "+
			"asserting a boundary at; the frame cap itself needs review", largest)
	}
	body := make([]byte, largest)
	for i := range body {
		body[i] = byte(i * 31)
	}
	cid := sha256.Sum256(body)

	if err := Put(ctx, addr, cid, body); err != nil {
		t.Fatalf("Put refused a %d-byte body that fits the %d-byte frame cap "+
			"(request is %d bytes): %v", largest, maxRequestFrame,
			putRequestLen(largest), err)
	}
	stored, err := bodyStore.Get(cid)
	if err != nil {
		t.Fatalf("the boundary-sized body was accepted but not stored: %v", err)
	}
	if sha256.Sum256(stored) != cid {
		t.Fatal("the stored boundary-sized body does not hash to its CID")
	}
}

// TestPutRefusesAnOversizeBodyWithItsOwnReason is the second, separate pin.
//
// A client-side impossibility must be refused BEFORE sending, with a reason that
// names the limit. Reporting the server's generic "400 bad request" is the exact
// string that made this defect take a probe to find.
func TestPutRefusesAnOversizeBodyWithItsOwnReason(t *testing.T) {
	addr, bodyStore := newServeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	body := make([]byte, 8192)
	for i := range body {
		body[i] = byte(i)
	}
	cid := sha256.Sum256(body)

	err := Put(ctx, addr, cid, body)
	if err == nil {
		t.Fatal("Put accepted an 8 KiB body that cannot fit the server's 4 KiB " +
			"request frame; either the cap moved or the limit is unchecked")
	}
	msg := err.Error()
	if strings.Contains(msg, "400 bad request") {
		t.Fatalf("an impossible body was sent anyway and the server's generic "+
			"refusal was reported; the client knows the limit and must name it: %v", err)
	}
	if !strings.Contains(msg, "request frame") && !strings.Contains(msg, "too large") {
		t.Fatalf("the refusal names no limit, so an operator cannot act on it: %v", err)
	}
	if _, gerr := bodyStore.Get(cid); gerr == nil {
		t.Fatal("an oversize body was stored despite the refusal")
	}
}
