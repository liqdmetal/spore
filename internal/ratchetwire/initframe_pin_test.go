package ratchetwire

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/store"
)

// TestInitFrameHandshakePinned builds a real init frame from a real X3DH
// handshake and pins the 81-byte handshake encoding. It fails if the init
// encoding changes, which would break the wire format.
func TestInitFrameHandshakePinned(t *testing.T) {
	body := store.NewMemStore()
	b, spk := bytes.Repeat([]byte{22}, 32), bytes.Repeat([]byte{33}, 32)
	states, err := NewFileStateStore(t.TempDir(), bytes.Repeat([]byte{9}, 32))
	journalMust(t, err)
	sender, err := NewDurableEndpoint(body, states, time.Now())
	journalMust(t, err)
	bundle, err := ratchet.BuildBundle(b, spk, 1, nil, 0)
	journalMust(t, err)
	pin, err := secure.SigPubOf(b)
	journalMust(t, err)
	p, _, sid, err := sender.SendFirstSession(bytes.Repeat([]byte{11}, 32), bundle, pin, []byte("bootstrap"), time.Now().Add(time.Hour))
	journalMust(t, err)
	raw, err := GetBody(body, p, time.Now())
	journalMust(t, err)

	frame, err := Parse(raw)
	if err != nil {
		t.Fatalf("parse init frame: %v", err)
	}
	if frame.Kind != FrameInit {
		t.Fatalf("kind %d, want FrameInit", frame.Kind)
	}
	if got := len(frame.Handshake); got != 81 {
		t.Fatalf("init handshake length %d, want 81", got)
	}
	hs, err := frame.HandshakeMessage()
	if err != nil {
		t.Fatalf("decode handshake: %v", err)
	}
	if hs.SessionID != sid {
		t.Fatal("handshake session does not match frame session")
	}
	if !bytes.Equal(hs.MarshalBinary(), frame.Handshake) {
		t.Fatal("handshake does not re-encode to the stored bytes")
	}

	// Pin a fixed handshake so any encoding change fails this test.
	fixed := &ratchet.HandshakeMessage{
		IKPub:     [32]byte{1},
		EKPub:     [32]byte{2},
		SPKID:     3,
		OPKID:     4,
		SessionID: [8]byte{5},
		Degraded:  true,
	}
	// IKPub and EKPub set only their first byte; the rest are zero.
	const want = "01" + "00000000000000000000000000000000000000000000000000000000000000" +
		"02" + "00000000000000000000000000000000000000000000000000000000000000" +
		"03000000" + "04000000" + "05" + "00000000000000" + "01"
	if got := hex.EncodeToString(fixed.MarshalBinary()); got != want {
		t.Fatalf("init handshake encoding changed:\n got %s\nwant %s", got, want)
	}
	if len(fixed.MarshalBinary()) != 81 {
		t.Fatalf("pinned handshake length %d, want 81", len(fixed.MarshalBinary()))
	}
}
