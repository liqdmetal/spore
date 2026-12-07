// Package store is the off-chain layer: a content-addressed, TTL-bound store
// for message bodies (ciphertext). This is where "compost" actually happens —
// the body never touches the chain, and it is evicted from the store once its
// deadline passes.
//
// The interface is transport-agnostic: an in-memory implementation ships
// first; a p2p gossip/DHT with the same contract is the intended production
// backend. Nodes cache bodies for N blocks then drop them.
package store

import (
	"errors"
	"time"
)

var (
	// ErrNotFound means the body is unknown at this node.
	ErrNotFound = errors.New("store: not found")
	// ErrExpired means the body was present but has passed its deadline and
	// was (or should be) evicted.
	ErrExpired = errors.New("store: expired")
	// ErrDeadlineUnrepresentable means Put was handed a deadline the on-disk
	// records cannot hold. Writing it anyway would store a DIFFERENT retention
	// decision than the caller asked for -- measured both directions: an
	// overflow of `UnixMilli()` to "0" turns a requested burn into the
	// never-expires sentinel (immortal ciphertext), and any other overflow
	// expires the body before it was written. Neither is a retention choice the
	// store is entitled to make, so it refuses and names the cause.
	ErrDeadlineUnrepresentable = errors.New("store: deadline out of representable range")
	// ErrBodyMismatch means a store SERVED bytes that do not hash to the
	// address they were asked for. Not a missing body and not an expired one:
	// the bytes arrived, and they are the wrong bytes -- which is what a
	// corrupted, swapped or substituted object looks like from the caller's
	// side. It is REFUSED rather than returned, because the caller's next move
	// is to decrypt whatever it was handed.
	ErrBodyMismatch = errors.New("store: served body does not hash to the requested cid")
	// ErrBodyTooLarge means a store answer was longer than this client will
	// hold. Named apart from ErrBodyMismatch deliberately: a TRUNCATED answer
	// and a CORRUPTED one fail the same hash test and want opposite remedies
	// (raise the cap versus change the store), so the count travels with the
	// verdict instead of both collapsing into one word.
	ErrBodyTooLarge = errors.New("store: served body exceeds the client read cap")
	// ErrPutBodyMismatch means Put was handed a body that does not hash to the
	// address it was offered under, and REFUSED to keep it. Deliberately not
	// ErrBodyMismatch: that one means a store SERVED the wrong bytes, where the
	// remedy is to distrust the substrate; this one means the caller ASKED for a
	// body to be filed under someone else's address, where the remedy is to fix
	// the caller. Keeping them one word would send an operator hunting a lying
	// store for a bug in their own put.
	//
	// MEASURED 2026-12-22 on DESKTOP-V52NF2O through the real Put/Get pair, before
	// this sentinel existed: MemStore and DiskStore each returned nil and KEPT the
	// bytes, so an unservable body was retained until its deadline -- or for ever
	// with no deadline -- while the pusher was told the store had accepted it. The
	// read leg then refused it with ErrBodyMismatch, so the writer and the reader
	// disagreed about which party was at fault.
	ErrPutBodyMismatch = errors.New("store: refused a body that does not hash to the address it was offered under")
)

// The machine-readable half of a refusal.
//
// A REFUSAL'S STATUS CODE CANNOT CARRY ITS CAUSE ACROSS THIS BOUNDARY. The
// server answers 500 both for "the body I hold does not hash to the address you
// asked for" and for "my disk is failing", and the client is not supposed to
// parse an error body to tell them apart. Those want OPPOSITE remedies --
// replace or distrust the substrate, versus retry the server -- so the cause
// travels as a header beside the status rather than as prose inside it.
//
// It is not a new disclosure: the 500 body has always carried err.Error(),
// which names the same cause in words. This makes it readable by a program
// instead of only by a human.
const (
	// CauseHeader is the response header naming a classified refusal.
	CauseHeader = "X-Spore-Cause"
	// CauseBodyMismatch is the value for a served body that does not hash to
	// the requested CID -- corruption, substitution or a swap at the substrate.
	CauseBodyMismatch = "body-mismatch"
)

// Store is a content-addressed body store with bounded retention.
type Store interface {
	// Put stores body under cid, retaining it until deadline.
	Put(cid [32]byte, body []byte, deadline time.Time) error
	// Get returns the body, or ErrExpired / ErrNotFound.
	Get(cid [32]byte) ([]byte, error)
	// Delete removes a body immediately.
	Delete(cid [32]byte) error
	// Reap evicts every body whose deadline has passed and returns the count.
	Reap(now time.Time) int
	// Len reports the number of stored bodies.
	Len() int
}

// LocatorStore is implemented by carriers whose native content address differs
// from Spore's SHA-256 CID. PutWithLocator returns the portable native locator;
// callers must carry it alongside the SHA-256 CID. GetWithLocator retrieves by
// that locator, while the caller still verifies the returned bytes against cid.
type LocatorStore interface {
	PutWithLocator(cid [32]byte, body []byte, deadline time.Time) ([32]byte, error)
	GetWithLocator(cid [32]byte, locator [32]byte) ([]byte, error)
}
