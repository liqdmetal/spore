package ratchetwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/liqdmetal/spore/internal/ratchet"
)

// capMsg is the body a peer sends once per session to advertise reply padding.
// It travels unpadded, so a legacy peer sees an ordinary (ignorable) message.
// It is both the advertisement and the receiver's opt-in: the peer can unpad
// only after this frame arrives.
var capMsg = []byte("spore-cap/1\nreply-pad\n")

// receivePlain returns the application payload of a decrypted continuation.
//
// The capability message is a control frame: never padded, and receiving it is
// the receiver's opt-in to padded replies from this peer. Everything else is
// padded once both directions are recorded, and passed through unchanged
// otherwise, because without the opt-in a padded frame is indistinguishable
// from text.
func (e *Endpoint) receivePlain(id [8]byte, framed []byte) ([]byte, error) {
	if bytes.Equal(framed, capMsg) {
		e.Sessions.setReplyPad(id)
		return framed, nil
	}
	if e.Sessions.hasReplyPad(id) && e.Sessions.hasAdvertised(id) {
		return unpadPlaintext(framed)
	}
	return framed, nil
}

// Advertise emits this endpoint's capability message on a session, at most once.
// The caller must publish the returned body through the same carrier it uses for
// messages; until the peer receives it, that peer cannot read a padded frame.
// The bool reports whether a frame was produced.
//
// The already-advertised check, the send and the record all happen under the
// session lock: concurrent callers must not each decide to advertise and emit
// duplicate control frames.
func (e *Endpoint) Advertise(id [8]byte, deadline time.Time) (Pointer, []byte, bool, error) {
	if e == nil || e.Sessions == nil || e.Store == nil {
		return Pointer{}, nil, false, errors.New("ratchetwire: incomplete endpoint")
	}
	var ptr Pointer
	emitted := false
	err := e.Sessions.withSession(id, func(s *ratchet.Session) error {
		if e.Sessions.hasAdvertisedLocked(id) {
			return nil
		}
		p, err := e.sendLocked(id, s, capMsg, deadline)
		if err != nil {
			return err
		}
		ptr = p
		e.Sessions.setAdvertisedLocked(id)
		emitted = true
		return nil
	})
	if err != nil {
		return Pointer{}, nil, false, err
	}
	if !emitted {
		return Pointer{}, nil, false, nil
	}
	return ptr, pointerFor(ptr), true, nil
}

// replyPadField and replyPadSentField are the durable sibling keys recorded next
// to the ratchet state. reply_pad means the peer advertised to us; reply_pad_sent
// means we advertised to the peer. A missing key means "not yet", so state
// written before either field existed keeps legacy (unpadded) behaviour.
const (
	replyPadField     = "reply_pad"
	replyPadSentField = "reply_pad_sent"
)

// withReplyPadCaps records both directions of the capability in an exported
// session. ratchet.ImportState ignores unknown fields, so the blob stays
// readable, and state with nothing to record is returned untouched.
func withReplyPadCaps(state []byte, peer, sent bool) ([]byte, error) {
	if !peer && !sent {
		return state, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(state, &fields); err != nil {
		return nil, fmt.Errorf("ratchetwire: session state: %w", err)
	}
	fields[replyPadField] = json.RawMessage(strconv.FormatBool(peer))
	fields[replyPadSentField] = json.RawMessage(strconv.FormatBool(sent))
	return json.Marshal(fields)
}

// hasReplyPadCaps reports the capability recorded in an exported session.
// Malformed or legacy state reports neither direction.
func hasReplyPadCaps(state []byte) (peer, sent bool) {
	var fields struct {
		Peer bool `json:"reply_pad"`
		Sent bool `json:"reply_pad_sent"`
	}
	if json.Unmarshal(state, &fields) != nil {
		return false, false
	}
	return fields.Peer, fields.Sent
}

// IsControlMessage reports whether a received plaintext is a protocol control
// frame rather than application text. The reply-padding capability is one: it
// updates session state on receipt and must never be shown as a message.
func IsControlMessage(plain []byte) bool { return bytes.Equal(plain, capMsg) }
