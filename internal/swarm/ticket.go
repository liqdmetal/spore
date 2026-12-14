package swarm

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Ticket is everything a recipient needs to fetch and decrypt one shared file:
// which manifest (SwarmID) and the key that opens it and every piece (Key).
//
// A TICKET IS THE SECRET. Anyone holding it can read the file for as long as
// any holder keeps the pieces. It is meant to travel only inside an end-to-end
// encrypted message, never in a URL, a log line or a tracker record.
type Ticket struct {
	SwarmID [32]byte
	Key     [KeySize]byte
}

// TicketSize is the binary length of a ticket: version(1) + swarm id + key.
const TicketSize = 1 + 32 + KeySize

// ticketPrefix marks the text form. The version is part of the prefix so a
// future format is refused by name rather than misparsed.
const ticketPrefix = "spore-swarm-1:"

// ErrTicket means the bytes or text are not a v1 ticket.
var ErrTicket = errors.New("swarm: malformed ticket")

// Marshal returns the 65-byte binary form.
func (t Ticket) Marshal() []byte {
	out := make([]byte, 0, TicketSize)
	out = append(out, Version)
	out = append(out, t.SwarmID[:]...)
	out = append(out, t.Key[:]...)
	return out
}

// UnmarshalTicket parses the binary form. Exact length, known version.
func UnmarshalTicket(b []byte) (Ticket, error) {
	var t Ticket
	if len(b) != TicketSize {
		return t, fmt.Errorf("%w: %d bytes, want %d", ErrTicket, len(b), TicketSize)
	}
	if b[0] != Version {
		return t, fmt.Errorf("%w: version %d", ErrTicket, b[0])
	}
	copy(t.SwarmID[:], b[1:33])
	copy(t.Key[:], b[33:])
	return t, nil
}

// String returns the text form: the prefix and 128 lowercase hex digits.
func (t Ticket) String() string {
	return ticketPrefix + hex.EncodeToString(t.SwarmID[:]) + hex.EncodeToString(t.Key[:])
}

// ParseTicket parses the text form. It accepts exactly what String produces:
// lowercase hex, no whitespace, nothing after the last digit.
func ParseTicket(s string) (Ticket, error) {
	var t Ticket
	body, ok := strings.CutPrefix(s, ticketPrefix)
	if !ok {
		return t, fmt.Errorf("%w: missing %q prefix", ErrTicket, ticketPrefix)
	}
	if len(body) != 2*(32+KeySize) {
		return t, fmt.Errorf("%w: %d hex digits, want %d", ErrTicket, len(body), 2*(32+KeySize))
	}
	if body != strings.ToLower(body) {
		return t, fmt.Errorf("%w: hex must be lowercase", ErrTicket)
	}
	raw, err := hex.DecodeString(body)
	if err != nil {
		return t, fmt.Errorf("%w: %v", ErrTicket, err)
	}
	copy(t.SwarmID[:], raw[:32])
	copy(t.Key[:], raw[32:])
	return t, nil
}
