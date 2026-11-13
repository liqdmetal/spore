package main

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// deliverPointer is the carrier leg a published pointer takes: the body is
// already in the shared store, so the pointer bytes are all the peer needs.
func deliverPointer(t *testing.T, ep *ratchetwire.DurableEndpoint, raw []byte) {
	t.Helper()
	pp, err := ratchetwire.ParsePointerPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ep.ReceiveNext(ratchetwire.Pointer{Route: pp.Route, CID: pp.CID, BurnDeadline: pp.BurnDeadline}, time.Now())
	if err != nil {
		t.Fatalf("deliver capability: %v", err)
	}
}

// webShow runs one stored pointer through the same seam recvOnce uses for the
// browser inbox: fetch the frame, ingest it, and return the browser's view.
func webShow(t *testing.T, k *continuityE2Kit, ptr ratchetwire.Pointer) (webMsg, bool) {
	t.Helper()
	frame, err := ratchetwire.FetchFrame(k.body, ptr, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	m, show, err := new(webE2).ingestFrame(k.receiver, frame, ptr)
	if err != nil {
		t.Fatalf("web ingest: %v", err)
	}
	return m, show
}

// webAdvertise runs the browser's half of the reply-pad handshake through the
// same helper the CLI uses, delivering its capability to the sender.
func webAdvertise(t *testing.T, k *continuityE2Kit) {
	t.Helper()
	if err := publishReplyPad(k.receiver, k.session, time.Hour, func(raw []byte) error {
		deliverPointer(t, k.sender, raw)
		return nil
	}); err != nil {
		t.Fatalf("web advertise: %v", err)
	}
}

// senderAdvertise advertises from the far side and returns the frame's pointer.
func senderAdvertise(t *testing.T, k *continuityE2Kit) ratchetwire.Pointer {
	t.Helper()
	ptr, _, ok, err := k.sender.Advertise(k.session, time.Now().Add(time.Hour))
	if err != nil || !ok {
		t.Fatalf("sender advertise: ok=%v err=%v", ok, err)
	}
	return ptr
}

// A padded reply reaches the browser as the sender's original bytes. The payload
// is deliberately shaped like a valid padded frame — a u32 length prefix and a
// bucket-multiple total — so a second unpad anywhere downstream would truncate
// it to "hello" instead of the full 256 bytes.
func TestWebReplyRendersPaddedPayloadVerbatim(t *testing.T) {
	k := newContinuityE2Kit(t)
	webAdvertise(t, k)

	// The capability is protocol state: the inbox drops it and never shows it,
	// and receiving it is what opts the browser in.
	if m, show := webShow(t, k, senderAdvertise(t, k)); show {
		t.Fatalf("capability frame rendered as a message: %d bytes", len(m.Text))
	}

	orig := make([]byte, ratchetwire.PadBucket)
	binary.LittleEndian.PutUint32(orig[:4], 5)
	copy(orig[4:], "hello")
	for i := 9; i < len(orig); i++ {
		orig[i] = '.'
	}
	ptr, _ := k.send(t, orig)
	m, show := webShow(t, k, ptr)
	if !show {
		t.Fatal("padded reply was dropped from the browser inbox")
	}
	if len(m.Text) != len(orig) {
		t.Fatalf("web text is %d bytes, want %d: the payload was truncated or unpadded twice", len(m.Text), len(orig))
	}
	if m.Text != string(orig) {
		t.Fatal("web text does not match the sender's original payload")
	}
}

// A browser whose opt-in has not arrived yet sees the padded frame unguessed:
// it renders the wire bytes rather than a guess at the payload.
func TestWebReplyPassesThroughUnoptedPadding(t *testing.T) {
	k := newContinuityE2Kit(t)
	webAdvertise(t, k)

	// The sender advertises, but its capability is never delivered: the
	// browser's two-way gate stays shut even though it may be padded toward.
	senderAdvertise(t, k)

	payload := []byte("padded but unopted")
	ptr, _ := k.send(t, payload)
	m, show := webShow(t, k, ptr)
	if !show {
		t.Fatal("unopted padded frame was dropped instead of shown")
	}
	wire := []byte(m.Text)
	if bytes.Equal(wire, payload) {
		t.Fatal("web recovered the payload without an opt-in: it guessed at padded bytes")
	}
	if len(wire) != ratchetwire.PadBucket {
		t.Fatalf("web did not pass the padded frame through: %d bytes, want %d", len(wire), ratchetwire.PadBucket)
	}
	if got := binary.LittleEndian.Uint32(wire[:4]); got != uint32(len(payload)) {
		t.Fatalf("passed-through prefix = %d, want %d", got, len(payload))
	}
}
