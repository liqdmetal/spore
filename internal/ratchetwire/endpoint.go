package ratchetwire

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/liqdmetal/spore/internal/ratchet"
)

// Endpoint is the endpoint-local E2 adapter. It never writes session state to
// a carrier or body store; callers persist ExportState through a protected
// local keystore.
//
// Per docs/RATCHET.md §6, the 0xE2 envelope's authentication is the X3DH
// handshake plus the double-ratchet chain itself: there is deliberately NO
// outer envelope-v2 (0xE1) signature on ratcheted frames — a per-message
// Ed25519 signature would be redundant and would reintroduce the
// double-wrapping and send/recv asymmetry removed by the E2 audit (H1/H2).
// Sender attribution comes from X3DH binding both pinned identities; see
// RATCHET.md §6 and SENDER_AUTH.md.
type Endpoint struct {
	Sessions *SessionTable
	Store    BodyStore
}

func NewEndpoint(st BodyStore) *Endpoint {
	return &Endpoint{Sessions: NewSessionTable(), Store: st}
}

func exportSession(s *ratchet.Session) ([]byte, error) {
	if s == nil {
		return nil, errors.New("ratchetwire: nil session")
	}
	return s.Export()
}

func pointerFor(p Pointer) []byte {
	return PayloadForPointer(p).MarshalBinary()
}

// SendFirst creates an X3DH init frame, stores it off-chain, and returns the
// pointer plus its canonical chain encoding. The caller posts only the pointer.
//
// SendFirst is SendFirstSession with the session id discarded; callers that
// must persist the session durably should use SendFirstSession.
func (e *Endpoint) SendFirst(identity []byte, bundle *ratchet.SPKBundle, pinnedSig []byte, plaintext []byte, deadline time.Time) (Pointer, []byte, error) {
	p, raw, _, err := e.SendFirstSession(identity, bundle, pinnedSig, plaintext, deadline)
	return p, raw, err
}

// SendFirstSession is SendFirst plus the new session's id.
//
// The session id is returned DIRECTLY rather than being recovered by fetching
// the just-stored frame back out of the body store. That recovery step was a
// real bug: it had to synthesise a "now" just under the frame's burn deadline,
// and the stored deadline is truncated to whole seconds while a caller-supplied
// deadline is not. With nanoseconds present (any real `time.Now().Add(ttl)`),
// the synthesised instant landed in the SAME second as the deadline, FetchFrame
// rejected the frame as expired, and the send failed AFTER the body was already
// stored. Tests missed it because they pass deadlines built from
// `now.Truncate(time.Second)`, which has zero nanoseconds.
//
// Deriving the id from the map of live sessions is also wrong: an endpoint can
// hold several sessions and map iteration order is undefined. Returning it from
// the handshake is both correct and free.
func (e *Endpoint) SendFirstSession(identity []byte, bundle *ratchet.SPKBundle, pinnedSig []byte, plaintext []byte, deadline time.Time) (Pointer, []byte, [8]byte, error) {
	if e == nil || e.Store == nil || e.Sessions == nil {
		return Pointer{}, nil, [8]byte{}, errors.New("ratchetwire: incomplete endpoint")
	}
	s, hs, err := ratchet.EstablishInitiator(identity, bundle, pinnedSig)
	if err != nil {
		return Pointer{}, nil, [8]byte{}, err
	}

	msg, err := s.Encrypt(plaintext)
	if err != nil {
		return Pointer{}, nil, [8]byte{}, err
	}
	frame, err := NewInitFrame(hs, msg, deadline)
	if err != nil {
		return Pointer{}, nil, [8]byte{}, err
	}
	state, err := exportSession(s)
	if err != nil {
		return Pointer{}, nil, [8]byte{}, err
	}
	if err := e.Sessions.Restore(hs.SessionID, state); err != nil {
		return Pointer{}, nil, [8]byte{}, fmt.Errorf("ratchetwire: install initiator: %w", err)
	}
	ptr, err := PutFrame(e.Store, frame)
	if err != nil {
		e.Sessions.Erase(hs.SessionID)
		return Pointer{}, nil, [8]byte{}, err
	}
	return ptr, pointerFor(ptr), hs.SessionID, nil
}

// ReceiveFirst validates an off-chain init frame before installing endpoint
// state. The caller has already decoded the signed handshake and fetched the body.
func (e *Endpoint) ReceiveFirst(identity, spk []byte, opk *[32]byte, frame Frame, rawFrame []byte) ([]byte, error) {
	return e.receiveFirst(identity, spk, opk, frame, rawFrame, nil, nil)
}

// receiveFirst runs the init path. pool, when non-nil, classifies each failure
// by stage (see PrekeyRejectedError). commit, when non-nil, runs only after the
// first message authenticates; if it fails, the candidate session is erased.
func (e *Endpoint) receiveFirst(identity, spk []byte, opk *[32]byte, frame Frame, rawFrame []byte, pool *OPKPool, commit func() error) ([]byte, error) {
	if e == nil || e.Sessions == nil {
		return nil, errors.New("ratchetwire: incomplete endpoint")
	}
	if frame.Kind != FrameInit {
		return nil, errors.New("ratchetwire: not an init frame")
	}
	hs, err := frame.HandshakeMessage()
	if err != nil {
		return nil, err
	}
	s, err := ratchet.EstablishResponder(identity, spk, opk, hs)
	if err != nil {
		return nil, pool.fail(StageValidate, hs.OPKID, err)
	}
	if err := e.Sessions.AcceptInit(hs, s, rawFrame); err != nil {
		return nil, pool.fail(StageValidate, hs.OPKID, err)
	}
	// Decrypt after publishing so the session transition is serialized with
	// installation. If authentication fails, remove this just-installed
	// session so a valid retry with the same init cannot be permanently blocked.
	plaintext, err := s.DecryptWithDeadline(frame.Message, time.Unix(int64(frame.Deadline), 0))
	if err != nil {
		e.Sessions.Erase(hs.SessionID)
		return nil, pool.fail(StageAuthenticate, hs.OPKID, err)
	}
	if commit != nil {
		if err := commit(); err != nil {
			e.Sessions.Erase(hs.SessionID)
			return nil, pool.fail(StageCommit, hs.OPKID, err)
		}
	}

	return plaintext, nil
}

// ReceiveFirstFromPool consumes the handshake's OPK durably before accepting.
func (e *Endpoint) ReceiveFirstFromOPKPool(identity, spk []byte, pool *OPKPool, frame Frame, rawFrame []byte) ([]byte, error) {
	if pool == nil {
		return nil, errors.New("ratchetwire: nil OPK pool")
	}
	hs, err := frame.HandshakeMessage()
	if err != nil {
		return nil, err
	}
	if hs.Degraded {
		return e.receiveFirst(identity, spk, nil, frame, rawFrame, pool, nil)
	}
	opk, err := pool.Peek(hs.OPKID)
	if err != nil {
		return nil, pool.fail(StageLookup, hs.OPKID, err)
	}
	return e.receiveFirst(identity, spk, &opk, frame, rawFrame, pool, func() error {
		return pool.TakeMatching(hs.OPKID, opk)
	})
}

// sendLocked encrypts plaintext and stores it as this session's next frame. The
// caller holds the session lock.
func (e *Endpoint) sendLocked(id [8]byte, s *ratchet.Session, plaintext []byte, deadline time.Time) (Pointer, error) {
	msg, err := s.Encrypt(plaintext)
	if err != nil {
		return Pointer{}, err
	}
	frame, err := NewMessageFrame(id, msg, deadline)
	if err != nil {
		return Pointer{}, err
	}
	return PutFrame(e.Store, frame)
}

// SendNext encrypts a continuation, stores it under a fresh CID, and returns
// the opaque chain pointer. State persistence must occur after this returns and
// before the application acknowledges delivery.
//
// A continuation is padded only when both directions are known: the peer has
// advertised (so it can unpad) and this endpoint has advertised to it (so the
// opt-in frame reached the peer before this frame). The capability message
// itself is never padded; sending it records the advertisement.
func (e *Endpoint) SendNext(id [8]byte, plaintext []byte, deadline time.Time) (Pointer, []byte, error) {
	if e == nil || e.Store == nil || e.Sessions == nil {
		return Pointer{}, nil, errors.New("ratchetwire: incomplete endpoint")
	}
	advertise := bytes.Equal(plaintext, capMsg)
	pad := !advertise && e.Sessions.hasReplyPad(id) && e.Sessions.hasAdvertised(id)
	var ptr Pointer
	err := e.Sessions.withSession(id, func(s *ratchet.Session) error {
		out := plaintext
		if pad {
			padded, err := padPlaintext(plaintext)
			if err != nil {
				return err
			}
			out = padded
		}
		p, err := e.sendLocked(id, s, out, deadline)
		if err != nil {
			return err
		}
		ptr = p
		if advertise {
			e.Sessions.setAdvertisedLocked(id)
		}
		return nil
	})
	if err != nil {
		return Pointer{}, nil, err
	}
	return ptr, pointerFor(ptr), nil
}

func (e *Endpoint) ReceiveNext(p Pointer, now time.Time) ([]byte, error) {
	if e == nil || e.Store == nil || e.Sessions == nil {
		return nil, errors.New("ratchetwire: incomplete endpoint")
	}
	frame, err := FetchFrame(e.Store, p, now)
	if err != nil {
		return nil, err
	}
	if frame.Kind != FrameMessage {
		return nil, errors.New("ratchetwire: expected continuation")
	}
	framed, err := e.Sessions.Decrypt(frame.SessionID, frame.Message, time.Unix(int64(frame.Deadline), 0))
	if err != nil {
		return nil, err
	}
	return e.receivePlain(frame.SessionID, framed)
}
