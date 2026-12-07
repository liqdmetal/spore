package main

import (
	"time"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// publishReplyPad posts this endpoint's capability frame for a session, when one
// is due, through the same carrier the following message uses.
//
// Reply padding needs both peers to have advertised before either pads, so this
// is what makes padded replies reachable. The capability frame is never padded,
// and a peer that predates reply padding reads it as an ordinary message it can
// ignore. Publishing it before the message is what guarantees the peer's opt-in
// lands ahead of any padded frame.
func publishReplyPad(ep *ratchetwire.DurableEndpoint, sid [8]byte, ttl time.Duration, post func(raw []byte) error) error {
	_, raw, ok, err := ep.Advertise(sid, time.Now().Add(ttl))
	if err != nil || !ok {
		return err
	}
	return post(raw)
}
