package ratchetwire

import (
	"bytes"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/store"
)

// capSession establishes a session from a sender endpoint to a responder
// endpoint over one shared body store. It returns both endpoints and the
// session id the sender created.
func capSession(t *testing.T) (sender, responder *Endpoint, sid [8]byte, body *store.MemStore) {
	t.Helper()
	body = store.NewMemStore()
	b, spk := bytes.Repeat([]byte{22}, 32), bytes.Repeat([]byte{33}, 32)
	bundle, err := ratchet.BuildBundle(b, spk, 1, nil, 0)
	journalMust(t, err)
	pin, err := secure.SigPubOf(b)
	journalMust(t, err)

	sender = NewEndpoint(body)
	responder = NewEndpoint(body)
	ptr, _, id, err := sender.SendFirstSession(bytes.Repeat([]byte{11}, 32), bundle, pin, []byte("bootstrap"), time.Now().Add(time.Hour))
	journalMust(t, err)
	if _, err := responder.ReceiveFirst(b, spk, nil, mustFrame(t, body, ptr), nil); err != nil {
		t.Fatalf("responder receive init: %v", err)
	}
	return sender, responder, id, body
}

func mustFrame(t *testing.T, body *store.MemStore, p Pointer) Frame {
	t.Helper()
	raw, err := GetBody(body, p, time.Now())
	journalMust(t, err)
	f, err := Parse(raw)
	journalMust(t, err)
	return f
}

// advertise emits from's capability frame and delivers it to the peer, which is
// what a carrier does with a published body.
func advertise(t *testing.T, from, to *Endpoint, sid [8]byte) {
	t.Helper()
	p, _, ok, err := from.Advertise(sid, time.Now().Add(time.Hour))
	journalMust(t, err)
	if !ok {
		t.Fatal("endpoint had already advertised on this session")
	}
	got, err := to.ReceiveNext(p, time.Now())
	if err != nil {
		t.Fatalf("deliver capability: %v", err)
	}
	if !bytes.Equal(got, capMsg) {
		t.Fatalf("delivered capability = %q, want %q", got, capMsg)
	}
}

// rawFrame decrypts a stored continuation on a throwaway clone of the session,
// without padding handling and without advancing the endpoint. That is exactly
// what an endpoint which predates reply padding sees on the wire.
func rawFrame(t *testing.T, ep *Endpoint, body *store.MemStore, p Pointer) []byte {
	t.Helper()
	f := mustFrame(t, body, p)
	state, err := ep.Sessions.Export(f.SessionID)
	journalMust(t, err)
	clone, err := ratchet.ImportState(state)
	journalMust(t, err)
	defer clone.Erase()
	out, err := clone.DecryptWithDeadline(f.Message, f.DeadlineTime())
	journalMust(t, err)
	return out
}

func isPaddedFrame(b []byte) bool { return len(b) >= PadBucket && len(b)%PadBucket == 0 }

func TestCapabilityMessageRecognised(t *testing.T) {
	ep := NewEndpoint(nil)
	id := [8]byte{1}
	if _, err := ep.receivePlain(id, capMsg); err != nil {
		t.Fatal(err)
	}
	if !ep.Sessions.hasReplyPad(id) {
		t.Fatal("capability message did not opt the receiver in")
	}
	if _, err := ep.receivePlain([8]byte{2}, []byte("plain reply")); err != nil {
		t.Fatal(err)
	}
	if ep.Sessions.hasReplyPad([8]byte{2}) {
		t.Fatal("plain text opted the receiver in")
	}
}

// A framed reply that arrives before the opt-in cannot be told apart from text,
// so it is handed on unchanged: not truncated, not an error. The send path can
// no longer produce this pairing, which is why the case is covered here.
func TestPaddedFrameWithoutOptInPassesThrough(t *testing.T) {
	ep := NewEndpoint(nil)
	id := [8]byte{7}
	framed, err := padPlaintext([]byte("padded reply"))
	journalMust(t, err)
	got, err := ep.receivePlain(id, framed)
	journalMust(t, err)
	if !bytes.Equal(got, framed) {
		t.Fatalf("unopted receiver rewrote a padded frame: got %d bytes, want %d", len(got), len(framed))
	}
	if ep.Sessions.hasReplyPad(id) {
		t.Fatal("plain frame opted the receiver in")
	}
}

// A peer that never advertises is never padded toward: its messages stay
// byte-for-byte plaintext, however many are sent.
func TestLegacyPeerReceivesUnpaddedReply(t *testing.T) {
	sender, responder, sid, body := capSession(t)
	// The sender advertises, which a legacy peer reads as an ordinary message.
	advertise(t, sender, responder, sid)

	for _, msg := range []string{"legacy reply", "second legacy reply"} {
		reply := []byte(msg)
		ptr, _, err := sender.SendNext(sid, reply, time.Now().Add(time.Hour))
		journalMust(t, err)
		if sender.Sessions.hasReplyPad(sid) {
			t.Fatal("a peer that never advertises must not be recorded as capable")
		}
		if got := rawFrame(t, responder, body, ptr); !bytes.Equal(got, reply) {
			t.Fatalf("legacy peer got %q, want plain %q", got, reply)
		}
		got, err := responder.ReceiveNext(ptr, time.Now())
		journalMust(t, err)
		if !bytes.Equal(got, reply) {
			t.Fatalf("legacy peer read %q, want %q", got, reply)
		}
	}
}

// Both directions advertise before either pads, and each side decodes the
// other's padded replies on the real send and receive paths.
func TestCapablePeersRoundTripPaddedReplies(t *testing.T) {
	sender, receiver, sid, body := capSession(t)
	advertise(t, receiver, sender, sid)
	advertise(t, sender, receiver, sid)
	if !sender.Sessions.hasReplyPad(sid) || !sender.Sessions.hasAdvertised(sid) {
		t.Fatal("sender must know both directions before padding")
	}
	if !receiver.Sessions.hasReplyPad(sid) || !receiver.Sessions.hasAdvertised(sid) {
		t.Fatal("receiver must know both directions before padding")
	}

	toReceiver := []byte("padded hello")
	ptr, _, err := sender.SendNext(sid, toReceiver, time.Now().Add(time.Hour))
	journalMust(t, err)
	if framed := rawFrame(t, receiver, body, ptr); !isPaddedFrame(framed) {
		t.Fatalf("sender reply was not padded: %d bytes", len(framed))
	}
	got, err := receiver.ReceiveNext(ptr, time.Now())
	journalMust(t, err)
	if !bytes.Equal(got, toReceiver) {
		t.Fatalf("receiver decoded %q, want %q", got, toReceiver)
	}

	toSender := []byte("padded reply back")
	back, _, err := receiver.SendNext(sid, toSender, time.Now().Add(time.Hour))
	journalMust(t, err)
	if framed := rawFrame(t, sender, body, back); !isPaddedFrame(framed) {
		t.Fatalf("receiver reply was not padded: %d bytes", len(framed))
	}
	gotBack, err := sender.ReceiveNext(back, time.Now())
	journalMust(t, err)
	if !bytes.Equal(gotBack, toSender) {
		t.Fatalf("sender decoded %q, want %q", gotBack, toSender)
	}
}

// A peer that never advertises is never sent framing it cannot read. This pins
// the old-receiver break at the wire: the pre-padding receiver decrypts and sees
// the length prefix instead of the payload.
func TestLegacyReceiverCannotReadPaddedFrame(t *testing.T) {
	sender, legacy, sid, body := capSession(t)
	advertise(t, legacy, sender, sid)
	advertise(t, sender, legacy, sid)

	reply := []byte("padded for a capable peer")
	ptr, _, err := sender.SendNext(sid, reply, time.Now().Add(time.Hour))
	journalMust(t, err)
	seen := rawFrame(t, legacy, body, ptr)
	if !isPaddedFrame(seen) {
		t.Fatalf("sender did not pad: %d bytes", len(seen))
	}
	if bytes.Equal(seen, reply) {
		t.Fatal("pre-padding receiver unexpectedly recovered the payload")
	}
	unpadded, err := unpadPlaintext(seen)
	journalMust(t, err)
	if !bytes.Equal(unpadded, reply) {
		t.Fatalf("frame did not survive: got %q, want %q", unpadded, reply)
	}
}

// that has already opted in must still accept a repeated one.
func TestCapabilityMessageRepeatedAfterOptIn(t *testing.T) {
	sender, receiver, sid, _ := capSession(t)
	advertise(t, receiver, sender, sid)
	advertise(t, sender, receiver, sid)

	again, _, err := sender.SendNext(sid, capMsg, time.Now().Add(time.Hour))
	journalMust(t, err)
	got, err := receiver.ReceiveNext(again, time.Now())
	journalMust(t, err)
	if !bytes.Equal(got, capMsg) {
		t.Fatalf("repeated capability got %q, want %q", got, capMsg)
	}
	if !IsControlMessage(got) {
		t.Fatal("a delivered capability frame must be classified as protocol control, not message text")
	}
	// And the session still pads afterwards.
	reply := []byte("still padded")
	ptr, _, err := sender.SendNext(sid, reply, time.Now().Add(time.Hour))
	journalMust(t, err)
	gotReply, err := receiver.ReceiveNext(ptr, time.Now())
	journalMust(t, err)
	if !bytes.Equal(gotReply, reply) {
		t.Fatalf("after repeat decoded %q, want %q", gotReply, reply)
	}
}

// The advertisement is emitted before the first padded frame, and never before
// the peer has opted in: a sender that has not advertised keeps sending plain
// frames even though the peer advertised to it.
func TestAdvertisesBeforeFirstPaddedFrame(t *testing.T) {
	sender, receiver, sid, body := capSession(t)
	advertise(t, receiver, sender, sid)
	if !sender.Sessions.hasReplyPad(sid) {
		t.Fatal("sender did not record the peer's advertisement")
	}

	// No advertisement from this sender yet: it must not pad.
	early := []byte("must stay plain")
	ptr, _, err := sender.SendNext(sid, early, time.Now().Add(time.Hour))
	journalMust(t, err)
	if framed := rawFrame(t, receiver, body, ptr); !bytes.Equal(framed, early) {
		t.Fatalf("padded before advertising: %d bytes for %d-byte payload", len(framed), len(early))
	}
	if got, err := receiver.ReceiveNext(ptr, time.Now()); err != nil || !bytes.Equal(got, early) {
		t.Fatalf("peer read %q (err %v), want %q", got, err, early)
	}

	// Advertise, then the next reply is padded and still decodes exactly.
	advertise(t, sender, receiver, sid)
	reply := []byte("padded after advertising")
	p2, _, err := sender.SendNext(sid, reply, time.Now().Add(time.Hour))
	journalMust(t, err)
	if framed := rawFrame(t, receiver, body, p2); !isPaddedFrame(framed) {
		t.Fatalf("reply after advertising was not padded: %d bytes", len(framed))
	}
	got, err := receiver.ReceiveNext(p2, time.Now())
	journalMust(t, err)
	if !bytes.Equal(got, reply) {
		t.Fatalf("peer decoded %q, want %q", got, reply)
	}
}

// A durable restart must not pad toward a peer that has not re-advertised, must
// re-advertise before padding again, and must not repeat the advertisement once
// it has been recorded.
func TestDurableRestartDoesNotPadBeforeReAdvertise(t *testing.T) {
	body := store.NewMemStore()
	b, spk := bytes.Repeat([]byte{22}, 32), bytes.Repeat([]byte{33}, 32)
	bundle, err := ratchet.BuildBundle(b, spk, 1, nil, 0)
	journalMust(t, err)
	pin, err := secure.SigPubOf(b)
	journalMust(t, err)
	newEP := func() *DurableEndpoint {
		states, err := NewFileStateStore(t.TempDir(), bytes.Repeat([]byte{9}, 32))
		journalMust(t, err)
		ep, err := NewDurableEndpoint(body, states, time.Now())
		journalMust(t, err)
		return ep
	}
	sender, peer := newEP(), newEP()
	ptr, _, sid, err := sender.SendFirstSession(bytes.Repeat([]byte{11}, 32), bundle, pin, []byte("bootstrap"), time.Now().Add(time.Hour))
	journalMust(t, err)
	if _, err := peer.ReceiveFirst(b, spk, nil, mustFrame(t, body, ptr), nil); err != nil {
		t.Fatalf("peer receive init: %v", err)
	}
	// The peer advertises; the sender has not advertised yet.
	capPtr, _, ok, err := peer.Advertise(sid, time.Now().Add(time.Hour))
	journalMust(t, err)
	if !ok {
		t.Fatal("peer advertisement was not produced")
	}
	if _, err := sender.ReceiveNext(capPtr, time.Now()); err != nil {
		t.Fatalf("sender receive advertisement: %v", err)
	}

	// Restart: the peer's capability survives, our own advertisement never
	// happened, so nothing may be padded until we advertise.
	restarted := reopenJournal(t, sender)
	if !restarted.Sessions.hasReplyPad(sid) {
		t.Fatal("restart lost the peer's capability")
	}
	if restarted.Sessions.hasAdvertised(sid) {
		t.Fatal("restart invented an advertisement that was never sent")
	}
	before := []byte("plain across restart")
	bPtr, _, err := restarted.SendNext(sid, before, time.Now().Add(time.Hour))
	journalMust(t, err)
	if framed := rawFrame(t, peer.Endpoint, body, bPtr); !bytes.Equal(framed, before) {
		t.Fatalf("padded before re-advertising: %d bytes for %d-byte payload", len(framed), len(before))
	}
	if got, err := peer.ReceiveNext(bPtr, time.Now()); err != nil || !bytes.Equal(got, before) {
		t.Fatalf("peer read %q (err %v), want %q", got, err, before)
	}
	// Re-advertise, then padding resumes.
	advPtr, _, ok, err := restarted.Advertise(sid, time.Now().Add(time.Hour))
	journalMust(t, err)
	if !ok {
		t.Fatal("re-advertisement was not produced")
	}
	if _, err := peer.ReceiveNext(advPtr, time.Now()); err != nil {
		t.Fatalf("peer receive re-advertisement: %v", err)
	}
	after := []byte("padded after re-advertising")
	aPtr, _, err := restarted.SendNext(sid, after, time.Now().Add(time.Hour))
	journalMust(t, err)
	if framed := rawFrame(t, peer.Endpoint, body, aPtr); !isPaddedFrame(framed) {
		t.Fatalf("padding did not resume: %d bytes", len(framed))
	}
	if got, err := peer.ReceiveNext(aPtr, time.Now()); err != nil || !bytes.Equal(got, after) {
		t.Fatalf("peer read %q (err %v), want %q", got, err, after)
	}

	// A second restart keeps both directions and produces no duplicate control
	// frame.
	settled := reopenJournal(t, restarted)
	if !settled.Sessions.hasAdvertised(sid) || !settled.Sessions.hasReplyPad(sid) {
		t.Fatal("second restart lost a capability direction")
	}
	if _, _, ok, err := settled.Advertise(sid, time.Now().Add(time.Hour)); err != nil || ok {
		t.Fatalf("duplicate advertisement after restart (ok=%v, err=%v)", ok, err)
	}
	again := []byte("still padded")
	sPtr, _, err := settled.SendNext(sid, again, time.Now().Add(time.Hour))
	journalMust(t, err)
	if framed := rawFrame(t, peer.Endpoint, body, sPtr); !isPaddedFrame(framed) {
		t.Fatalf("padding stopped after second restart: %d bytes", len(framed))
	}
}

// state, so a reopened endpoint still knows the peer advertised reply padding.
func TestJournaledCapabilitySurvivesReopen(t *testing.T) {
	body := store.NewMemStore()
	b, spk := bytes.Repeat([]byte{22}, 32), bytes.Repeat([]byte{33}, 32)
	bundle, err := ratchet.BuildBundle(b, spk, 1, nil, 0)
	journalMust(t, err)
	pin, err := secure.SigPubOf(b)
	journalMust(t, err)
	newEP := func() *DurableEndpoint {
		states, err := NewFileStateStore(t.TempDir(), bytes.Repeat([]byte{9}, 32))
		journalMust(t, err)
		ep, err := NewDurableEndpoint(body, states, time.Now())
		journalMust(t, err)
		return ep
	}
	sender, responder := newEP(), newEP()
	ptr, _, sid, err := sender.SendFirstSession(bytes.Repeat([]byte{11}, 32), bundle, pin, []byte("bootstrap"), time.Now().Add(time.Hour))
	journalMust(t, err)
	if _, err := responder.ReceiveFirst(b, spk, nil, mustFrame(t, body, ptr), nil); err != nil {
		t.Fatalf("responder receive init: %v", err)
	}
	capPtr, _, ok, err := responder.Advertise(sid, time.Now().Add(time.Hour))
	journalMust(t, err)
	if !ok {
		t.Fatal("first advertisement was not produced")
	}
	if _, err := sender.ReceiveNextJournaled(capPtr, time.Now(), func([]byte) bool { return true }, func(*ReceivePending) error { return nil }); err != nil {
		t.Fatalf("sender journaled capability receive: %v", err)
	}
	restored := reopenJournal(t, sender)
	if !restored.Sessions.hasReplyPad(sid) {
		t.Fatal("journaled capability was lost on reopen")
	}
	if restored.Sessions.hasAdvertised(sid) {
		t.Fatal("capability learned from a peer was mistaken for our own advertisement")
	}
}
