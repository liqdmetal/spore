// Package swarm shares one file as a set of encrypted, content-addressed
// pieces, and fetches it back with every byte verified before it is used.
//
// A file is cut into fixed-size pieces. Each piece is sealed with a key derived
// from a fresh random file key and stored under the sha256 of its ciphertext,
// which is the same address rule internal/store already enforces. A manifest
// lists the piece addresses in order; it is sealed too, and the address of its
// ciphertext is the SWARM ID. A recipient needs two things, carried together in
// a Ticket: the swarm id and the file key.
//
// WHAT A HOLDER CAN AND CANNOT DO. A node that stores the pieces sees
// ciphertext and its sizes. It can verify a piece against its address without
// any key, so it can serve and re-serve honestly. It cannot read a piece, and
// it cannot read the manifest, so on its own it does not know which pieces
// belong to one file or in what order.
//
// WHAT THIS PACKAGE DOES NOT DO. It does not find holders, talk to a network,
// or hide who is fetching: the caller supplies a Source that returns bytes for
// an address, and peers that exchange pieces see each other's network
// addresses. See docs/SWARM.md for the format and its limits.
package swarm

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/store"
)

const (
	// Version is the manifest, ticket and key-derivation version.
	Version = 1
	// KeySize is the file key length in bytes.
	KeySize = 32
	// PadBucket is the unit the final piece is padded to, the same bucket
	// longmsg pads a body to. Every other piece is exactly the piece size, so
	// ciphertext sizes reveal the file length only to within one bucket.
	PadBucket = 1024
	// MinPieceSize and MaxPieceSize bound the piece size a manifest may name.
	// The upper bound keeps one sealed piece (piece + 16-byte tag) under the
	// 64 MiB body cap of the peer transport with room to spare.
	MinPieceSize = PadBucket
	MaxPieceSize = 32 << 20
	// DefaultPieceSize is used when Options.PieceSize is zero.
	DefaultPieceSize = 4 << 20
	// MaxPieces bounds a manifest: 2^20 pieces is 4 TiB at the default size and
	// a 32 MiB manifest, itself under the transport's body cap.
	MaxPieces = 1 << 20
	// MaxNameLen is the longest suggested file name, in bytes.
	MaxNameLen = 255
	// tagSize is the Poly1305 tag XChaCha20-Poly1305 appends.
	tagSize = 16
)

// Domain-separation labels. They are wire constants: changing one changes every
// key and therefore every address.
const (
	infoPieceKey    = "spore/swarm/v1/piece-key"
	infoManifestKey = "spore/swarm/v1/manifest-key"
	aadPiece        = "spore/swarm/v1/piece"
	aadManifest     = "spore/swarm/v1/manifest"
	noncePiece      = "spore-swarm-pc-1" // 16 bytes, then the piece index
	nonceManifest   = "spore-swarm-manifest-v1\x00"
)

var (
	// ErrManifestAuth means the manifest ciphertext hashed to the swarm id but
	// did not open under the ticket's key: a wrong key, or a body that is not a
	// manifest at all.
	ErrManifestAuth = errors.New("swarm: manifest does not open under this key")
	// ErrPieceAuth means a piece hashed to the address the manifest gave but
	// did not open as that piece of that file. The addresses were honest and
	// the manifest was not: only someone holding the file key can cause it.
	ErrPieceAuth = errors.New("swarm: piece is not the piece the manifest claims")
	// ErrTooLarge means the manifest names a file longer than the caller's cap.
	ErrTooLarge = errors.New("swarm: file exceeds the caller's length cap")
	// ErrExists means FetchToFile was asked to write over an existing file.
	ErrExists = errors.New("swarm: destination already exists")
	// ErrBodyCap means a share would need a body larger than Options.MaxBody:
	// a piece too big for the store, or a file with so many pieces that its
	// manifest would be. Refused before the body is stored, because a store
	// that accepts a body it cannot serve back leaves a share nobody can fetch.
	ErrBodyCap = errors.New("swarm: body exceeds the store's per-body limit")
)

// MaxFileFor returns the largest file a share can carry when every stored body
// must be at most maxBody bytes, at this piece size and with a name of nameLen
// bytes: the manifest, not the pieces, is what runs out first. It returns 0
// when no file fits (a piece alone is over the limit).
func MaxFileFor(maxBody int, pieceSize uint32, nameLen int) uint64 {
	if maxBody <= 0 || int64(pieceSize)+tagSize > int64(maxBody) {
		return 0
	}
	n := manifestPieceLimit(maxBody, nameLen)
	if n < 1 {
		return 0
	}
	return n * uint64(pieceSize)
}

// manifestPieceLimit is the most piece addresses a sealed manifest can list
// and still be at most maxBody bytes.
func manifestPieceLimit(maxBody, nameLen int) uint64 {
	room := maxBody - tagSize - manifestFixedSize - nameLen
	if room < 32 {
		return 0
	}
	return min(uint64(room/32), MaxPieces)
}

// Putter is the half of store.Store that Share needs.
type Putter interface {
	Put(cid [32]byte, body []byte, deadline time.Time) error
}

// Options controls Share.
type Options struct {
	// PieceSize is the plaintext piece size. Zero means DefaultPieceSize.
	PieceSize uint32
	// Name is a suggested file name for the recipient, or "".
	Name string
	// Deadline is passed to the store with every body. The zero time means the
	// store's "no deadline"; a share that should compost must set it.
	Deadline time.Time
	// MaxBody, when non-zero, is the largest body the store can hold AND
	// serve back. Share refuses a piece size whose sealed pieces exceed it, and
	// stops (removing what it stored) as soon as the file has more pieces than
	// a manifest under that size can list. Zero means no limit.
	MaxBody int
}

// Share reads r to the end, stores it in st as sealed pieces plus a sealed
// manifest, and returns the ticket that fetches it.
//
// It holds two pieces in memory at most, whatever the length of r: one being
// sealed and one read ahead, which is how it learns that a piece is the last.
//
// THE FILE KEY IS FRESH PER CALL AND MUST STAY THAT WAY. Piece nonces are
// derived from the piece index alone, which is safe only because no two shares
// ever use the same key. That is why the key is generated here and there is no
// exported way to supply one.
//
// On failure, bodies already stored are removed when st can delete, and are
// otherwise left to the store's deadline.
func Share(st Putter, r io.Reader, opt Options) (Ticket, *Manifest, error) {
	var key [KeySize]byte
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		return Ticket{}, nil, fmt.Errorf("swarm: file key: %w", err)
	}
	defer crypto.Zero(key[:])
	return shareWithKey(st, r, key, opt)
}

// shareWithKey is Share with the key supplied. Unexported on purpose: see the
// nonce note on Share. Tests use it to reproduce the published vectors.
func shareWithKey(st Putter, r io.Reader, key [KeySize]byte, opt Options) (t Ticket, m *Manifest, err error) {
	pieceSize := opt.PieceSize
	if pieceSize == 0 {
		pieceSize = DefaultPieceSize
	}
	if !ValidPieceSize(pieceSize) {
		return t, nil, fmt.Errorf("%w: piece size %d", ErrManifestFormat, pieceSize)
	}
	if err := ValidName(opt.Name); err != nil {
		return t, nil, err
	}
	pieceLimit := uint64(MaxPieces)
	if opt.MaxBody > 0 {
		if int64(pieceSize)+tagSize > int64(opt.MaxBody) {
			return t, nil, fmt.Errorf("%w: a %d-byte piece seals to %d bytes, the store holds at most %d",
				ErrBodyCap, pieceSize, int64(pieceSize)+tagSize, opt.MaxBody)
		}
		if pieceLimit = manifestPieceLimit(opt.MaxBody, len(opt.Name)); pieceLimit < 1 {
			return t, nil, fmt.Errorf("%w: no manifest fits in %d bytes", ErrBodyCap, opt.MaxBody)
		}
	}
	pieceKey, manifestKey, err := deriveKeys(key)
	if err != nil {
		return t, nil, err
	}
	defer crypto.Zero(pieceKey)
	defer crypto.Zero(manifestKey)

	var stored [][32]byte
	defer func() {
		if err == nil {
			return
		}
		if d, ok := st.(interface{ Delete(cid [32]byte) error }); ok {
			for _, cid := range stored {
				_ = d.Delete(cid)
			}
		}
	}()

	cur := make([]byte, pieceSize)
	next := make([]byte, pieceSize)
	defer crypto.Zero(cur)
	defer crypto.Zero(next)

	m = &Manifest{PieceSize: pieceSize, Name: opt.Name}
	curN, err := readFull(r, cur)
	if err != nil {
		return t, nil, err
	}
	for index := uint64(0); ; index++ {
		if index >= MaxPieces {
			return t, nil, fmt.Errorf("%w: more than %d pieces", ErrManifestFormat, MaxPieces)
		}
		if index >= pieceLimit {
			return t, nil, fmt.Errorf("%w: more than %d pieces of %d bytes would make a manifest over %d bytes (largest file at this piece size: %d bytes)",
				ErrBodyCap, pieceLimit, pieceSize, opt.MaxBody, pieceLimit*uint64(pieceSize))
		}
		nextN := 0
		if curN == int(pieceSize) {
			// A full piece may or may not be the last one; only reading on
			// can tell, and a zero-byte read at EOF means it was.
			if nextN, err = readFull(r, next); err != nil {
				return t, nil, err
			}
		}
		final := nextN == 0
		padded := cur[:curN]
		if final {
			padded = cur[:paddedSize(uint32(curN))]
			clear(padded[curN:])
		}
		ct, err := crypto.SealAAD(padded, pieceKey, pieceNonce(index), pieceAAD(index, final, uint32(curN)))
		if err != nil {
			return t, nil, fmt.Errorf("swarm: seal piece %d: %w", index, err)
		}
		cid := crypto.CID(ct)
		if err := st.Put(cid, ct, opt.Deadline); err != nil {
			return t, nil, fmt.Errorf("swarm: store piece %d: %w", index, err)
		}
		stored = append(stored, cid)
		m.Pieces = append(m.Pieces, cid)
		m.Length += uint64(curN)
		if final {
			break
		}
		cur, next = next, cur
		curN = nextN
	}

	plain, err := m.Encode()
	if err != nil {
		return t, nil, err
	}
	ct, err := crypto.SealAAD(plain, manifestKey, []byte(nonceManifest), []byte(aadManifest))
	if err != nil {
		return t, nil, fmt.Errorf("swarm: seal manifest: %w", err)
	}
	t.SwarmID = crypto.CID(ct)
	t.Key = key
	if err := st.Put(t.SwarmID, ct, opt.Deadline); err != nil {
		return Ticket{}, nil, fmt.Errorf("swarm: store manifest: %w", err)
	}
	return t, m, nil
}

// readFull fills buf from r and returns how many bytes it got. Reaching the end
// of r early is not an error here; any other read error is.
func readFull(r io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(r, buf)
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return n, nil
	}
	return n, fmt.Errorf("swarm: read input: %w", err)
}

// Source returns the body stored under cid by some holder. It may return any
// bytes at all: Fetch verifies every answer against the address it asked for.
type Source func(ctx context.Context, cid [32]byte) ([]byte, error)

// LocalStore is the half of store.Store that Fetch uses as its piece cache.
type LocalStore interface {
	Putter
	Get(cid [32]byte) ([]byte, error)
}

// FetchOptions controls Fetch.
type FetchOptions struct {
	// Local, when set, is consulted before the Source and receives every
	// verified body fetched from it. That is what makes a fetch resumable (a
	// second attempt asks the Source only for what is still missing) and what
	// lets a recipient serve the file onward: Local ends up holding exactly the
	// ciphertext the sender's store held, and no key.
	Local LocalStore
	// Deadline is the retention passed to Local for bodies stored there.
	Deadline time.Time
	// MaxLength, when non-zero, refuses a file longer than this before any
	// piece is fetched. The length comes from the authenticated manifest.
	MaxLength uint64
	// Parallel is how many pieces may be fetched at once (0 or 1: one at a
	// time). It also bounds memory: a piece fetched ahead of the one being
	// written waits in memory, and no more than Parallel pieces are ever
	// fetched and not yet written. Output order and the verified-prefix
	// contract are the same at any setting.
	Parallel int
}

// MaxParallel caps FetchOptions.Parallel. At the largest piece size it is
// 1 GiB of pieces in memory, which is already more than any fetch needs.
const MaxParallel = 32

// OpenManifest fetches, verifies and decrypts the manifest a ticket names,
// without fetching any piece. It is how a caller learns the length and the
// suggested name before deciding to download.
func OpenManifest(ctx context.Context, src Source, t Ticket, opt FetchOptions) (*Manifest, error) {
	_, manifestKey, err := deriveKeys(t.Key)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(manifestKey)
	ct, err := getVerified(ctx, src, opt, t.SwarmID, "manifest")
	if err != nil {
		return nil, err
	}
	plain, err := crypto.OpenAAD(ct, manifestKey, []byte(nonceManifest), []byte(aadManifest))
	if err != nil {
		return nil, ErrManifestAuth
	}
	return DecodeManifest(plain)
}

// Fetch retrieves the file a ticket names and writes its plaintext to w, in
// order, holding one piece in memory at a time.
//
// Every body is checked against the address it was requested under before it
// is decrypted, and a body that fails is refused with store.ErrBodyMismatch.
// Every piece is then opened as exactly "piece i of this file", so pieces
// cannot be reordered, repeated, or taken from another file.
//
// W RECEIVES PLAINTEXT AS EACH PIECE VERIFIES. If a later piece fails, w has
// already been given a correct prefix of the file and Fetch returns the error.
// A caller that must never expose a partial file uses FetchToFile.
func Fetch(ctx context.Context, src Source, t Ticket, w io.Writer, opt FetchOptions) (*Manifest, error) {
	m, err := OpenManifest(ctx, src, t, opt)
	if err != nil {
		return nil, err
	}
	if opt.MaxLength != 0 && m.Length > opt.MaxLength {
		return nil, fmt.Errorf("%w: %d bytes, cap %d", ErrTooLarge, m.Length, opt.MaxLength)
	}
	pieceKey, _, err := deriveKeys(t.Key)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(pieceKey)
	if err := fetchPieces(ctx, src, m, pieceKey, w, opt); err != nil {
		return nil, err
	}
	return m, nil
}

// openPiece fetches, verifies and decrypts piece i, returning the whole
// padded plaintext and how much of it is file. The caller zeroes it.
func openPiece(ctx context.Context, src Source, m *Manifest, pieceKey []byte, i uint64, opt FetchOptions) ([]byte, uint32, error) {
	ct, err := getVerified(ctx, src, opt, m.Pieces[i], fmt.Sprintf("piece %d", i))
	if err != nil {
		return nil, 0, err
	}
	last := uint64(len(m.Pieces)) - 1
	plainLen, paddedLen := m.pieceShape(i)
	if uint64(len(ct)) != uint64(paddedLen)+tagSize {
		return nil, 0, fmt.Errorf("%w: piece %d is %d bytes, the manifest implies %d",
			ErrPieceAuth, i, len(ct), uint64(paddedLen)+tagSize)
	}
	plain, err := crypto.OpenAAD(ct, pieceKey, pieceNonce(i), pieceAAD(i, i == last, plainLen))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: piece %d", ErrPieceAuth, i)
	}
	for _, b := range plain[plainLen:] {
		if b != 0 {
			crypto.Zero(plain)
			return nil, 0, fmt.Errorf("%w: piece %d has non-zero padding", ErrPieceAuth, i)
		}
	}
	return plain, plainLen, nil
}

type pieceResult struct {
	plain []byte
	n     uint32
	err   error
}

// fetchPieces writes every piece of m to w in order, with up to opt.Parallel
// pieces in flight.
//
// The window is a token per piece: the producer takes one before handing out
// piece i, and the writer returns it only after piece i is written. So at most
// Parallel pieces are ever fetched-but-unwritten, however slow piece 0 is, and
// a fast holder cannot run the fetch ahead into memory. On the first error the
// writer stops, cancels the rest, waits for every worker to finish (no
// goroutine outlives the call) and returns it; w has a verified prefix.
func fetchPieces(ctx context.Context, src Source, m *Manifest, pieceKey []byte, w io.Writer, opt FetchOptions) error {
	par := min(max(opt.Parallel, 1), MaxParallel)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type job struct {
		i   uint64
		out chan pieceResult
	}
	count := uint64(len(m.Pieces))
	tokens := make(chan struct{}, par)
	jobs := make(chan job)
	order := make(chan chan pieceResult, par)

	var wg sync.WaitGroup
	for range par {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case j, ok := <-jobs:
					if !ok {
						return
					}
					plain, n, err := openPiece(ctx, src, m, pieceKey, j.i, opt)
					j.out <- pieceResult{plain, n, err} // buffered: never blocks
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(order)
		defer close(jobs)
		for i := uint64(0); i < count; i++ {
			select {
			case <-ctx.Done():
				return
			case tokens <- struct{}{}:
			}
			out := make(chan pieceResult, 1)
			select {
			case <-ctx.Done():
				return
			case jobs <- job{i, out}:
			}
			order <- out // capacity par, and at most par tokens are out: never blocks
		}
	}()

	var failure error
	var i uint64
	for out := range order {
		var r pieceResult
		select {
		case r = <-out:
		case <-ctx.Done():
			r.err = ctx.Err()
		}
		if r.err == nil {
			_, r.err = w.Write(r.plain[:r.n])
			crypto.Zero(r.plain)
			if r.err != nil {
				r.err = fmt.Errorf("swarm: write piece %d: %w", i, r.err)
			}
		}
		if r.err != nil {
			failure = r.err
			break
		}
		<-tokens
		i++
	}
	cancel()
	wg.Wait()
	// Every worker has stopped, so the producer has closed order. Wipe any
	// piece a worker finished after the failure; nobody will write it.
	for out := range order {
		if r := <-out; r.plain != nil {
			crypto.Zero(r.plain)
		}
	}
	if failure == nil && i < count {
		// The producer stopped early without a piece failing: the caller's
		// context was cancelled.
		failure = context.Cause(ctx)
	}
	return failure
}

// FetchToFile fetches into path, and path exists afterwards only if the whole
// file verified. It writes to path+".part", syncs, and renames; on any failure
// the partial file is removed. It refuses to replace an existing path.
//
// Resuming is the job of FetchOptions.Local, not of the ".part" file: a second
// attempt rewrites the output from pieces already held locally.
func FetchToFile(ctx context.Context, src Source, t Ticket, path string, opt FetchOptions) (m *Manifest, err error) {
	if _, statErr := os.Lstat(path); statErr == nil {
		return nil, fmt.Errorf("%w: %s", ErrExists, path)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	part := path + ".part"
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(part)
		}
	}()
	if m, err = Fetch(ctx, src, t, f, opt); err != nil {
		return nil, err
	}
	if err = f.Sync(); err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	if err = os.Rename(part, path); err != nil {
		return nil, err
	}
	return m, nil
}

// getVerified returns the body for cid from the local cache if it holds an
// honest copy, and otherwise from the source. A source answer that does not
// hash to cid is refused and is never written to the cache.
func getVerified(ctx context.Context, src Source, opt FetchOptions, cid [32]byte, what string) ([]byte, error) {
	if opt.Local != nil {
		// A cache miss, an expired entry and a corrupt entry all mean the same
		// thing here: this copy cannot be used, ask a holder.
		if b, err := opt.Local.Get(cid); err == nil && crypto.CID(b) == cid {
			return b, nil
		}
	}
	if src == nil {
		return nil, fmt.Errorf("swarm: %s %x: %w", what, cid[:8], store.ErrNotFound)
	}
	b, err := src(ctx, cid)
	if err != nil {
		return nil, fmt.Errorf("swarm: fetch %s %x: %w", what, cid[:8], err)
	}
	if got := crypto.CID(b); got != cid {
		return nil, fmt.Errorf("swarm: %s: %w (want %x, got %x)", what, store.ErrBodyMismatch, cid[:8], got[:8])
	}
	if opt.Local != nil {
		if err := opt.Local.Put(cid, b, opt.Deadline); err != nil {
			return nil, fmt.Errorf("swarm: cache %s %x: %w", what, cid[:8], err)
		}
	}
	return b, nil
}

// deriveKeys expands the file key into the piece key and the manifest key with
// HKDF-SHA256 (no salt), one label each.
func deriveKeys(key [KeySize]byte) (pieceKey, manifestKey []byte, err error) {
	if pieceKey, err = hkdf.Key(sha256.New, key[:], nil, infoPieceKey, crypto.KeySize); err != nil {
		return nil, nil, err
	}
	if manifestKey, err = hkdf.Key(sha256.New, key[:], nil, infoManifestKey, crypto.KeySize); err != nil {
		return nil, nil, err
	}
	return pieceKey, manifestKey, nil
}

// pieceNonce is the 24-byte XChaCha20 nonce for piece i: a fixed 16-byte label
// and the index. Unique per piece under one piece key, and a piece key is never
// used for two files.
func pieceNonce(i uint64) []byte {
	n := make([]byte, 0, crypto.NonceSize)
	n = append(n, noncePiece...)
	return binary.BigEndian.AppendUint64(n, i)
}

// pieceAAD binds a piece to its place: its index, whether it is the last
// piece, and how many of its bytes are file rather than padding.
func pieceAAD(i uint64, final bool, plainLen uint32) []byte {
	a := make([]byte, 0, len(aadPiece)+8+1+4)
	a = append(a, aadPiece...)
	a = binary.BigEndian.AppendUint64(a, i)
	if final {
		a = append(a, 1)
	} else {
		a = append(a, 0)
	}
	return binary.BigEndian.AppendUint32(a, plainLen)
}
