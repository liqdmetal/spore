package swarm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Manifest is the decrypted description of one shared file: how it was cut and
// the address of every ciphertext piece, in order. It travels encrypted under
// the file key; its ciphertext's CID is the swarm id.
type Manifest struct {
	// PieceSize is the plaintext size of every piece but the last.
	PieceSize uint32
	// Length is the plaintext length of the whole file in bytes.
	Length uint64
	// Name is the sender's suggested file name, or "". It is UNTRUSTED on the
	// receiving side even after authentication: the sender chose it. ValidName
	// refuses anything that could leave the directory it is written into.
	Name string
	// Pieces holds the CID (sha256 of the ciphertext) of each piece, in order.
	Pieces [][32]byte
}

// The fixed part of the encoding, in bytes:
//
//	magic(8) version(2) reserved(2) pieceSize(4) length(8) nameLen(2) ... count(4)
const (
	manifestMagic     = "SPSWARM1"
	manifestFixedSize = 8 + 2 + 2 + 4 + 8 + 2 + 4
)

// MaxManifestSize is the largest plaintext manifest this version can produce.
const MaxManifestSize = manifestFixedSize + MaxNameLen + MaxPieces*32

var (
	// ErrManifestFormat means the bytes are not a canonical v1 manifest.
	ErrManifestFormat = errors.New("swarm: malformed manifest")
	// ErrManifestVersion means the manifest names a version this code does not
	// read. Named apart from ErrManifestFormat because the remedy differs:
	// upgrade the reader, versus distrust the sender.
	ErrManifestVersion = errors.New("swarm: unsupported manifest version")
	// ErrName means a file name that could escape, or cannot be created in, the
	// directory it would be written to.
	ErrName = errors.New("swarm: unsafe file name")
)

// ValidPieceSize reports whether n is a piece size v1 accepts: a multiple of
// PadBucket between MinPieceSize and MaxPieceSize.
func ValidPieceSize(n uint32) bool {
	return n >= MinPieceSize && n <= MaxPieceSize && n%PadBucket == 0
}

// PieceCount is the number of pieces a file of the given length is cut into.
// An empty file still has one piece (all padding), so that a swarm id always
// commits to at least one body and "no pieces" is never a valid manifest.
func PieceCount(length uint64, pieceSize uint32) uint64 {
	if length == 0 {
		return 1
	}
	ps := uint64(pieceSize)
	return (length-1)/ps + 1
}

// ValidName reports whether name is safe to use as a file name inside a
// directory the receiver chose. "" (no suggestion) is valid.
//
// It refuses path separators of every platform, drive and stream syntax (`:`),
// control bytes, "." and "..", and a trailing dot or space (Windows strips
// both, so "x. " and "x" would name the same file). It does NOT refuse Windows
// device names (CON, NUL, ...): that list is platform policy and belongs to the
// command that opens the file.
func ValidName(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > MaxNameLen {
		return fmt.Errorf("%w: %d bytes, limit %d", ErrName, len(name), MaxNameLen)
	}
	if !utf8.ValidString(name) {
		return fmt.Errorf("%w: not UTF-8", ErrName)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("%w: %q", ErrName, name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == ':' {
			return fmt.Errorf("%w: contains %q", ErrName, r)
		}
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return fmt.Errorf("%w: trailing dot or space", ErrName)
	}
	return nil
}

// Validate checks every field against the v1 rules, including that the piece
// count is exactly the one Length and PieceSize imply.
func (m *Manifest) Validate() error {
	if !ValidPieceSize(m.PieceSize) {
		return fmt.Errorf("%w: piece size %d", ErrManifestFormat, m.PieceSize)
	}
	want := PieceCount(m.Length, m.PieceSize)
	if want > MaxPieces {
		return fmt.Errorf("%w: %d pieces, limit %d", ErrManifestFormat, want, MaxPieces)
	}
	if uint64(len(m.Pieces)) != want {
		return fmt.Errorf("%w: %d piece addresses for a length that needs %d",
			ErrManifestFormat, len(m.Pieces), want)
	}
	return ValidName(m.Name)
}

// Encode returns the canonical plaintext encoding. All integers are big-endian.
func (m *Manifest) Encode() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, manifestFixedSize+len(m.Name)+32*len(m.Pieces))
	out = append(out, manifestMagic...)
	out = binary.BigEndian.AppendUint16(out, Version)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint32(out, m.PieceSize)
	out = binary.BigEndian.AppendUint64(out, m.Length)
	out = binary.BigEndian.AppendUint16(out, uint16(len(m.Name)))
	out = append(out, m.Name...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(m.Pieces)))
	for i := range m.Pieces {
		out = append(out, m.Pieces[i][:]...)
	}
	return out, nil
}

// DecodeManifest parses a plaintext manifest. It is strict: one encoding per
// manifest, no trailing bytes, reserved bits zero. Every length is checked
// against the bytes actually present before anything is allocated from it, so
// a hostile count cannot make the reader reserve memory it was not sent.
func DecodeManifest(b []byte) (*Manifest, error) {
	if len(b) < manifestFixedSize {
		return nil, fmt.Errorf("%w: %d bytes, shorter than the fixed header", ErrManifestFormat, len(b))
	}
	if string(b[:8]) != manifestMagic {
		return nil, fmt.Errorf("%w: bad magic", ErrManifestFormat)
	}
	if v := binary.BigEndian.Uint16(b[8:10]); v != Version {
		return nil, fmt.Errorf("%w: %d", ErrManifestVersion, v)
	}
	if binary.BigEndian.Uint16(b[10:12]) != 0 {
		return nil, fmt.Errorf("%w: reserved field is not zero", ErrManifestFormat)
	}
	m := &Manifest{
		PieceSize: binary.BigEndian.Uint32(b[12:16]),
		Length:    binary.BigEndian.Uint64(b[16:24]),
	}
	nameLen := int(binary.BigEndian.Uint16(b[24:26]))
	rest := b[26:]
	if nameLen > MaxNameLen || len(rest) < nameLen+4 {
		return nil, fmt.Errorf("%w: name length %d", ErrManifestFormat, nameLen)
	}
	m.Name = string(rest[:nameLen])
	rest = rest[nameLen:]
	count := uint64(binary.BigEndian.Uint32(rest[:4]))
	rest = rest[4:]
	if count > MaxPieces || uint64(len(rest)) != count*32 {
		return nil, fmt.Errorf("%w: %d piece addresses declared, %d bytes follow",
			ErrManifestFormat, count, len(rest))
	}
	m.Pieces = make([][32]byte, count)
	for i := range m.Pieces {
		copy(m.Pieces[i][:], rest[i*32:])
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

// pieceShape returns, for piece i of this manifest, the number of real
// plaintext bytes it carries and the padded plaintext length that was sealed.
func (m *Manifest) pieceShape(i uint64) (plainLen, paddedLen uint32) {
	return pieceShape(m.Length, m.PieceSize, i)
}

func pieceShape(length uint64, pieceSize uint32, i uint64) (plainLen, paddedLen uint32) {
	count := PieceCount(length, pieceSize)
	if i+1 < count {
		return pieceSize, pieceSize
	}
	plainLen = uint32(length - (count-1)*uint64(pieceSize))
	return plainLen, paddedSize(plainLen)
}

// paddedSize rounds a final piece up to the next PadBucket, and never to zero:
// an empty final piece is still one bucket of padding.
func paddedSize(plainLen uint32) uint32 {
	if plainLen == 0 {
		return PadBucket
	}
	return (plainLen + PadBucket - 1) / PadBucket * PadBucket
}
