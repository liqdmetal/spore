package swarm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/store"
)

// pattern is the vectors' plaintext: byte i is i mod 251.
func pattern(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i % 251)
	}
	return out
}

// from serves bodies out of a store, the way a holder would.
func from(st store.Store) Source {
	return func(_ context.Context, cid [32]byte) ([]byte, error) { return st.Get(cid) }
}

func mustShare(t *testing.T, st Putter, data []byte, opt Options) (Ticket, *Manifest) {
	t.Helper()
	tk, m, err := Share(st, bytes.NewReader(data), opt)
	if err != nil {
		t.Fatalf("Share: %v", err)
	}
	return tk, m
}

func TestNonceLabelsHaveTheLengthsTheCipherNeeds(t *testing.T) {
	if len(noncePiece)+8 != crypto.NonceSize {
		t.Fatalf("piece nonce label is %d bytes; label+index must be %d", len(noncePiece), crypto.NonceSize)
	}
	if len(nonceManifest) != crypto.NonceSize {
		t.Fatalf("manifest nonce is %d bytes, want %d", len(nonceManifest), crypto.NonceSize)
	}
}

func TestRoundTripIsByteIdenticalAtEveryBoundary(t *testing.T) {
	for _, tc := range []struct {
		size      int
		pieceSize uint32
	}{
		{0, 1024}, {1, 1024}, {1023, 1024}, {1024, 1024}, {1025, 1024},
		{2048, 1024}, {3000, 1024}, {10*1024 + 7, 1024}, {4096, 2048},
		{9<<20 + 5, 0}, // default 4 MiB pieces
	} {
		data := pattern(tc.size)
		st := store.NewMemStore()
		tk, m := mustShare(t, st, data, Options{PieceSize: tc.pieceSize, Name: "f.bin"})
		ps := tc.pieceSize
		if ps == 0 {
			ps = DefaultPieceSize
		}
		if m.Length != uint64(tc.size) || uint64(len(m.Pieces)) != PieceCount(uint64(tc.size), ps) {
			t.Fatalf("size %d: manifest says length %d in %d pieces", tc.size, m.Length, len(m.Pieces))
		}
		if st.Len() != len(m.Pieces)+1 {
			t.Fatalf("size %d: store holds %d bodies, want %d pieces + 1 manifest", tc.size, st.Len(), len(m.Pieces))
		}
		var out bytes.Buffer
		got, err := Fetch(context.Background(), from(st), tk, &out, FetchOptions{})
		if err != nil {
			t.Fatalf("size %d: Fetch: %v", tc.size, err)
		}
		if !bytes.Equal(out.Bytes(), data) {
			t.Fatalf("size %d: fetched %d bytes that differ from the %d shared", tc.size, out.Len(), tc.size)
		}
		if got.Name != "f.bin" || got.Length != m.Length {
			t.Fatalf("size %d: fetched manifest %+v", tc.size, got)
		}
	}
}

func TestEveryShareUsesAFreshKey(t *testing.T) {
	data := pattern(3000)
	st := store.NewMemStore()
	a, _ := mustShare(t, st, data, Options{PieceSize: 1024})
	b, _ := mustShare(t, st, data, Options{PieceSize: 1024})
	if a.Key == b.Key || a.SwarmID == b.SwarmID {
		t.Fatal("two shares of the same bytes produced the same key or swarm id")
	}
	if st.Len() != 2*(3+1) {
		t.Fatalf("store holds %d bodies; the same file shared twice must not share a single ciphertext", st.Len())
	}
}

// The vectors were produced by ref/swarm_ref.py, written from the spec without
// reading this package. Agreement is two implementations, not one checked
// against itself.
func TestPublishedVectorsReproduce(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "swarm-vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc struct {
		Spec  string `json:"spec"`
		Cases []struct {
			Title        string   `json:"title"`
			FileKey      string   `json:"file_key_hex"`
			PieceSize    uint32   `json:"piece_size"`
			Name         string   `json:"name"`
			Length       int      `json:"plaintext_length"`
			PlainSHA     string   `json:"plaintext_sha256"`
			PieceKey     string   `json:"piece_key_hex"`
			ManifestKey  string   `json:"manifest_key_hex"`
			PieceCIDs    []string `json:"piece_cids_hex"`
			FirstCTSHA   string   `json:"first_piece_ciphertext_sha256"`
			FirstCTLen   int      `json:"first_piece_ciphertext_length"`
			ManifestPT   string   `json:"manifest_plaintext_hex"`
			ManifestCT   string   `json:"manifest_ciphertext_hex"`
			SwarmID      string   `json:"swarm_id_hex"`
			TicketString string   `json:"ticket"`
			HolderTopic  string   `json:"holder_topic"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Spec != "spore/swarm-vectors/v1" || len(doc.Cases) < 8 {
		t.Fatalf("vectors: spec %q with %d cases", doc.Spec, len(doc.Cases))
	}
	for _, c := range doc.Cases {
		var key [KeySize]byte
		if n, err := hex.Decode(key[:], []byte(c.FileKey)); err != nil || n != KeySize {
			t.Fatalf("%s: bad key", c.Title)
		}
		data := pattern(c.Length)
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != c.PlainSHA {
			t.Fatalf("%s: plaintext pattern differs from the vector's", c.Title)
		}
		pk, mk, err := deriveKeys(key)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(pk) != c.PieceKey || hex.EncodeToString(mk) != c.ManifestKey {
			t.Fatalf("%s: derived keys differ", c.Title)
		}
		st := store.NewMemStore()
		tk, m, err := shareWithKey(st, bytes.NewReader(data), key, Options{PieceSize: c.PieceSize, Name: c.Name})
		if err != nil {
			t.Fatalf("%s: %v", c.Title, err)
		}
		if len(m.Pieces) != len(c.PieceCIDs) {
			t.Fatalf("%s: %d pieces, vector has %d", c.Title, len(m.Pieces), len(c.PieceCIDs))
		}
		for i := range m.Pieces {
			if hex.EncodeToString(m.Pieces[i][:]) != c.PieceCIDs[i] {
				t.Fatalf("%s: piece %d address differs", c.Title, i)
			}
		}
		first, err := st.Get(m.Pieces[0])
		if err != nil || len(first) != c.FirstCTLen {
			t.Fatalf("%s: first piece is %d bytes (%v), vector says %d", c.Title, len(first), err, c.FirstCTLen)
		}
		plain, err := m.Encode()
		if err != nil || hex.EncodeToString(plain) != c.ManifestPT {
			t.Fatalf("%s: manifest plaintext differs (%v)", c.Title, err)
		}
		ct, err := st.Get(tk.SwarmID)
		if err != nil || hex.EncodeToString(ct) != c.ManifestCT {
			t.Fatalf("%s: manifest ciphertext differs (%v)", c.Title, err)
		}
		if hex.EncodeToString(tk.SwarmID[:]) != c.SwarmID || tk.String() != c.TicketString {
			t.Fatalf("%s: swarm id or ticket differs", c.Title)
		}
		if Topic(tk) != c.HolderTopic {
			t.Fatalf("%s: holder topic differs from the reference", c.Title)
		}
		// And the other direction: the vector's ticket text fetches the file.
		parsed, err := ParseTicket(c.TicketString)
		if err != nil {
			t.Fatalf("%s: %v", c.Title, err)
		}
		var out bytes.Buffer
		if _, err := Fetch(context.Background(), from(st), parsed, &out, FetchOptions{}); err != nil || !bytes.Equal(out.Bytes(), data) {
			t.Fatalf("%s: fetch from the vector's ticket failed: %v", c.Title, err)
		}
	}
}

// A holder that alters any stored body, by one bit, is refused with the store's
// own mismatch error before the body reaches the cipher, and the output never
// contains a byte that did not verify.
func TestAnAlteredBodyIsRefusedBeforeItIsDecrypted(t *testing.T) {
	data := pattern(5*1024 + 300)
	st := store.NewMemStore()
	tk, m := mustShare(t, st, data, Options{PieceSize: 1024})
	targets := append([][32]byte{tk.SwarmID}, m.Pieces...)
	for n, target := range targets {
		lying := func(ctx context.Context, cid [32]byte) ([]byte, error) {
			b, err := st.Get(cid)
			if err == nil && cid == target {
				b[len(b)/2] ^= 0x01
			}
			return b, err
		}
		var out bytes.Buffer
		_, err := Fetch(context.Background(), lying, tk, &out, FetchOptions{})
		if !errors.Is(err, store.ErrBodyMismatch) {
			t.Fatalf("target %d: got %v, want store.ErrBodyMismatch", n, err)
		}
		// n == 0 is the manifest: nothing may have been written. Otherwise the
		// altered piece is piece n-1, so exactly the pieces before it are out.
		wantOut := 0
		if n > 0 {
			wantOut = (n - 1) * 1024
		}
		if out.Len() != wantOut || !bytes.Equal(out.Bytes(), data[:wantOut]) {
			t.Fatalf("target %d: %d bytes written, want the %d that verified", n, out.Len(), wantOut)
		}
	}
}

func TestAnHonestBodyUnderTheWrongAddressIsRefused(t *testing.T) {
	data := pattern(3 * 1024)
	st := store.NewMemStore()
	tk, m := mustShare(t, st, data, Options{PieceSize: 1024})
	swapping := func(ctx context.Context, cid [32]byte) ([]byte, error) {
		if cid == m.Pieces[1] {
			return st.Get(m.Pieces[2])
		}
		return st.Get(cid)
	}
	_, err := Fetch(context.Background(), swapping, tk, io.Discard, FetchOptions{})
	if !errors.Is(err, store.ErrBodyMismatch) {
		t.Fatalf("got %v, want store.ErrBodyMismatch", err)
	}
}

// reseal publishes a manifest of the caller's choosing under the real file
// key: what a recipient who turns hostile, or a hostile sender, can do. The
// piece addresses in it are honest, so every hash check passes; only the
// binding of each piece to its place can catch it.
func reseal(t *testing.T, st store.Store, tk Ticket, m *Manifest) Ticket {
	t.Helper()
	_, mk, err := deriveKeys(tk.Key)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := m.Encode()
	if err != nil {
		t.Fatalf("forged manifest does not encode: %v", err)
	}
	ct, err := crypto.SealAAD(plain, mk, []byte(nonceManifest), []byte(aadManifest))
	if err != nil {
		t.Fatal(err)
	}
	forged := Ticket{SwarmID: crypto.CID(ct), Key: tk.Key}
	if err := st.Put(forged.SwarmID, ct, time.Time{}); err != nil {
		t.Fatal(err)
	}
	return forged
}

func TestAManifestCannotReorderRepeatOrDropPieces(t *testing.T) {
	data := pattern(4 * 1024)
	st := store.NewMemStore()
	tk, m := mustShare(t, st, data, Options{PieceSize: 1024})
	cp := func() *Manifest {
		c := *m
		c.Pieces = append([][32]byte(nil), m.Pieces...)
		return &c
	}
	forgeries := map[string]*Manifest{}

	swapped := cp()
	swapped.Pieces[0], swapped.Pieces[1] = swapped.Pieces[1], swapped.Pieces[0]
	forgeries["two pieces swapped"] = swapped

	repeated := cp()
	repeated.Pieces[2] = repeated.Pieces[1]
	forgeries["one piece repeated"] = repeated

	// Drop the last piece and claim the file is one piece shorter. The piece
	// that is now last was sealed as "not final", so it must not open as final.
	dropped := cp()
	dropped.Pieces = dropped.Pieces[:3]
	dropped.Length = 3 * 1024
	forgeries["last piece dropped"] = dropped

	// Claim the final piece carries fewer real bytes than it was sealed with.
	shorter := cp()
	shorter.Length = 4*1024 - 10
	forgeries["length shortened inside the last piece"] = shorter

	for name, f := range forgeries {
		forged := reseal(t, st, tk, f)
		var out bytes.Buffer
		_, err := Fetch(context.Background(), from(st), forged, &out, FetchOptions{})
		if !errors.Is(err, ErrPieceAuth) {
			t.Errorf("%s: got %v, want ErrPieceAuth", name, err)
		}
	}
}

func TestAPieceFromAnotherFileDoesNotOpen(t *testing.T) {
	st := store.NewMemStore()
	tkA, mA := mustShare(t, st, pattern(2*1024), Options{PieceSize: 1024})
	_, mB := mustShare(t, st, bytes.Repeat([]byte{0xAA}, 2*1024), Options{PieceSize: 1024})
	f := *mA
	f.Pieces = [][32]byte{mA.Pieces[0], mB.Pieces[1]}
	forged := reseal(t, st, tkA, &f)
	_, err := Fetch(context.Background(), from(st), forged, io.Discard, FetchOptions{})
	if !errors.Is(err, ErrPieceAuth) {
		t.Fatalf("got %v, want ErrPieceAuth", err)
	}
}

func TestTheWrongKeyOpensNothing(t *testing.T) {
	st := store.NewMemStore()
	tk, _ := mustShare(t, st, pattern(2000), Options{PieceSize: 1024})
	tk.Key[0] ^= 1
	var out bytes.Buffer
	_, err := Fetch(context.Background(), from(st), tk, &out, FetchOptions{})
	if !errors.Is(err, ErrManifestAuth) || out.Len() != 0 {
		t.Fatalf("got %v with %d bytes written, want ErrManifestAuth and nothing written", err, out.Len())
	}
}

func TestManifestDecodingIsStrict(t *testing.T) {
	good := &Manifest{PieceSize: 1024, Length: 2500, Name: "a.txt", Pieces: make([][32]byte, 3)}
	enc, err := good.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := DecodeManifest(enc); err != nil || back.Name != "a.txt" || back.Length != 2500 || len(back.Pieces) != 3 {
		t.Fatalf("round trip: %+v %v", back, err)
	}
	mutate := func(f func(b []byte) []byte) []byte { return f(append([]byte(nil), enc...)) }
	for name, tc := range map[string]struct {
		b    []byte
		want error
	}{
		"empty":                    {nil, ErrManifestFormat},
		"truncated header":         {enc[:20], ErrManifestFormat},
		"one byte short":           {enc[:len(enc)-1], ErrManifestFormat},
		"one address short":        {enc[:len(enc)-32], ErrManifestFormat},
		"trailing byte":            {append(append([]byte(nil), enc...), 0), ErrManifestFormat},
		"bad magic":                {mutate(func(b []byte) []byte { b[0] ^= 1; return b }), ErrManifestFormat},
		"future version":           {mutate(func(b []byte) []byte { b[9] = 2; return b }), ErrManifestVersion},
		"reserved bits set":        {mutate(func(b []byte) []byte { b[11] = 1; return b }), ErrManifestFormat},
		"piece size not a bucket":  {mutate(func(b []byte) []byte { b[15] = 1; return b }), ErrManifestFormat},
		"piece size zero":          {mutate(func(b []byte) []byte { b[12], b[13], b[14], b[15] = 0, 0, 0, 0; return b }), ErrManifestFormat},
		"length needs more pieces": {mutate(func(b []byte) []byte { b[22] = 0x20; return b }), ErrManifestFormat},
		"length needs fewer":       {mutate(func(b []byte) []byte { b[22], b[23] = 0, 5; return b }), ErrManifestFormat},
		"count larger than bytes":  {mutate(func(b []byte) []byte { b[26+5+3] = 200; return b }), ErrManifestFormat},
		"huge count, no bytes":     {mutate(func(b []byte) []byte { b[26+5] = 0xff; return b[:26+5+4] }), ErrManifestFormat},
		"name length past the end": {mutate(func(b []byte) []byte { b[24], b[25] = 0, 250; return b }), ErrManifestFormat},
		"name with a separator":    {mutate(func(b []byte) []byte { b[26] = '/'; return b }), ErrName},
		"name with a backslash":    {mutate(func(b []byte) []byte { b[26] = '\\'; return b }), ErrName},
		"name with a NUL":          {mutate(func(b []byte) []byte { b[27] = 0; return b }), ErrName},
	} {
		if _, err := DecodeManifest(tc.b); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
}

func TestNamesThatCouldLeaveTheDirectoryAreRefused(t *testing.T) {
	for _, bad := range []string{".", "..", "a/b", `a\b`, "C:evil", "x\x00y", "x\ny", "trailing.", "trailing ",
		string(bytes.Repeat([]byte{'a'}, MaxNameLen+1)), "bad\xffutf8"} {
		if err := ValidName(bad); !errors.Is(err, ErrName) {
			t.Errorf("%q: got %v, want ErrName", bad, err)
		}
		if _, _, err := Share(store.NewMemStore(), bytes.NewReader(nil), Options{Name: bad}); !errors.Is(err, ErrName) {
			t.Errorf("Share accepted the name %q: %v", bad, err)
		}
	}
	for _, ok := range []string{"", "a", "notes.txt", ".hidden", "..two-dots-prefix", "résumé ✓.pdf", "a b c"} {
		if err := ValidName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
}

func TestPieceSizesOutsideTheRulesAreRefused(t *testing.T) {
	for _, ps := range []uint32{1, 1023, 1025, MaxPieceSize + PadBucket, 1 << 31} {
		if _, _, err := Share(store.NewMemStore(), bytes.NewReader(pattern(10)), Options{PieceSize: ps}); !errors.Is(err, ErrManifestFormat) {
			t.Errorf("piece size %d: got %v, want ErrManifestFormat", ps, err)
		}
	}
}

// counting wraps a source and records every address asked of it.
type counting struct {
	mu     sync.Mutex
	asked  map[[32]byte]int
	total  int
	failAt int // fail the Nth call (1-based); 0 never fails
	inner  Source
}

func (c *counting) source() Source {
	return func(ctx context.Context, cid [32]byte) ([]byte, error) {
		c.mu.Lock()
		c.total++
		n := c.total
		if c.asked == nil {
			c.asked = map[[32]byte]int{}
		}
		c.asked[cid]++
		c.mu.Unlock()
		if c.failAt != 0 && n == c.failAt {
			return nil, errors.New("holder went away")
		}
		return c.inner(ctx, cid)
	}
}

func TestAnInterruptedFetchResumesWithoutRefetching(t *testing.T) {
	data := pattern(8 * 1024)
	sender := store.NewMemStore()
	tk, m := mustShare(t, sender, data, Options{PieceSize: 1024})
	local := store.NewMemStore()

	// First attempt: the manifest and four pieces arrive, the fifth piece's
	// request (the 6th call) fails.
	first := &counting{inner: from(sender), failAt: 6}
	_, err := Fetch(context.Background(), first.source(), tk, io.Discard, FetchOptions{Local: local})
	if err == nil {
		t.Fatal("the interrupted fetch reported success")
	}
	if local.Len() != 5 {
		t.Fatalf("after the interruption the local store holds %d bodies, want manifest + 4 pieces", local.Len())
	}

	second := &counting{inner: from(sender)}
	var out bytes.Buffer
	if _, err := Fetch(context.Background(), second.source(), tk, &out, FetchOptions{Local: local}); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if !bytes.Equal(out.Bytes(), data) {
		t.Fatal("resumed fetch produced different bytes")
	}
	if second.total != 4 {
		t.Fatalf("resume asked the holder for %d bodies, want only the 4 still missing", second.total)
	}
	for i, cid := range m.Pieces[:4] {
		if second.asked[cid] != 0 {
			t.Fatalf("resume refetched piece %d, which was already verified and held", i)
		}
	}
	if second.asked[tk.SwarmID] != 0 {
		t.Fatal("resume refetched the manifest")
	}

	// Third run: nothing is missing, so no holder is needed at all.
	out.Reset()
	if _, err := Fetch(context.Background(), nil, tk, &out, FetchOptions{Local: local}); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("fetch from the local store alone: %v", err)
	}
}

// rotten is a local cache one of whose entries has gone bad on disk.
type rotten struct {
	store.Store
	bad [32]byte
}

func (r rotten) Get(cid [32]byte) ([]byte, error) {
	b, err := r.Store.Get(cid)
	if err == nil && cid == r.bad {
		b[0] ^= 0xff
	}
	return b, err
}

func TestACorruptLocalCopyIsRefetchedNotTrusted(t *testing.T) {
	data := pattern(3 * 1024)
	sender := store.NewMemStore()
	tk, m := mustShare(t, sender, data, Options{PieceSize: 1024})
	local := store.NewMemStore()
	if _, err := Fetch(context.Background(), from(sender), tk, io.Discard, FetchOptions{Local: local}); err != nil {
		t.Fatal(err)
	}
	c := &counting{inner: from(sender)}
	var out bytes.Buffer
	_, err := Fetch(context.Background(), c.source(), tk, &out, FetchOptions{Local: rotten{local, m.Pieces[1]}})
	if err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("fetch over a corrupt cache entry: %v", err)
	}
	if c.total != 1 || c.asked[m.Pieces[1]] != 1 {
		t.Fatalf("holder was asked for %d bodies; want exactly the one corrupt piece", c.total)
	}
}

// A recipient that fetched through a local store holds exactly the sender's
// ciphertext and can serve a second recipient without the sender, and a holder
// that never saw the ticket can serve too.
func TestARecipientCanServeTheNextOne(t *testing.T) {
	data := pattern(5*1024 + 1)
	sender := store.NewMemStore()
	tk, m := mustShare(t, sender, data, Options{PieceSize: 1024})
	first := store.NewMemStore()
	if _, err := Fetch(context.Background(), from(sender), tk, io.Discard, FetchOptions{Local: first}); err != nil {
		t.Fatal(err)
	}
	if first.Len() != sender.Len() {
		t.Fatalf("recipient holds %d bodies, sender %d", first.Len(), sender.Len())
	}
	for _, cid := range append([][32]byte{tk.SwarmID}, m.Pieces...) {
		a, _ := sender.Get(cid)
		b, err := first.Get(cid)
		if err != nil || !bytes.Equal(a, b) {
			t.Fatalf("recipient's copy of %x differs from the sender's", cid[:4])
		}
	}
	var out bytes.Buffer
	if _, err := Fetch(context.Background(), from(first), tk, &out, FetchOptions{}); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("second recipient fetching from the first: %v", err)
	}
}

func TestNoPlaintextReachesTheStore(t *testing.T) {
	// A recognisable 64-byte marker repeated through the file must not appear
	// in any stored body, and neither may the file name.
	marker := []byte("PLAINTEXT-MARKER-PLAINTEXT-MARKER-PLAINTEXT-MARKER-PLAINTEXT-MRK")
	data := bytes.Repeat(marker, 100)
	rec := &recorder{}
	if _, _, err := Share(rec, bytes.NewReader(data), Options{PieceSize: 1024, Name: "secret-name.txt"}); err != nil {
		t.Fatal(err)
	}
	for _, b := range rec.bodies {
		if bytes.Contains(b, marker[:16]) || bytes.Contains(b, []byte("secret-name")) {
			t.Fatal("a stored body contains plaintext or the file name")
		}
	}
	// Ciphertext sizes: every piece but the last is pieceSize+tag, and the
	// last is a whole number of buckets + tag.
	for i, b := range rec.bodies[:len(rec.bodies)-1] {
		if (len(b)-tagSize)%PadBucket != 0 {
			t.Fatalf("piece %d is %d bytes: not a whole number of buckets plus the tag", i, len(b))
		}
	}
}

type recorder struct {
	bodies  [][]byte
	cids    [][32]byte
	failAt  int
	deleted [][32]byte
}

func (r *recorder) Put(cid [32]byte, body []byte, _ time.Time) error {
	if r.failAt != 0 && len(r.bodies)+1 == r.failAt {
		return errors.New("disk full")
	}
	if crypto.CID(body) != cid {
		return store.ErrPutBodyMismatch
	}
	r.bodies = append(r.bodies, append([]byte(nil), body...))
	r.cids = append(r.cids, cid)
	return nil
}

func (r *recorder) Delete(cid [32]byte) error {
	r.deleted = append(r.deleted, cid)
	return nil
}

func TestAFailedShareRemovesWhatItStored(t *testing.T) {
	rec := &recorder{failAt: 4}
	_, _, err := Share(rec, bytes.NewReader(pattern(6*1024)), Options{PieceSize: 1024})
	if err == nil {
		t.Fatal("Share reported success over a failing store")
	}
	if len(rec.cids) != 3 || len(rec.deleted) != 3 {
		t.Fatalf("stored %d, deleted %d; want the 3 stored before the failure all deleted", len(rec.cids), len(rec.deleted))
	}
	for i := range rec.cids {
		if rec.cids[i] != rec.deleted[i] {
			t.Fatalf("deleted address %d is not the one stored", i)
		}
	}
}

type failingReader struct{ after int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("input device error")
	}
	n := min(len(p), f.after)
	f.after -= n
	return n, nil
}

func TestAReadErrorIsNotMistakenForTheEndOfTheFile(t *testing.T) {
	st := store.NewMemStore()
	_, _, err := Share(st, &failingReader{after: 2500}, Options{PieceSize: 1024})
	if err == nil {
		t.Fatal("a failing input was shared as if it had ended")
	}
	if st.Len() != 0 {
		t.Fatalf("%d bodies left in the store after a failed share", st.Len())
	}
}

func TestFetchToFileLeavesNothingBehindOnFailure(t *testing.T) {
	data := pattern(4 * 1024)
	st := store.NewMemStore()
	tk, m := mustShare(t, st, data, Options{PieceSize: 1024})
	dir := t.TempDir()
	path := filepath.Join(dir, "out.bin")

	lying := func(ctx context.Context, cid [32]byte) ([]byte, error) {
		b, err := st.Get(cid)
		if err == nil && cid == m.Pieces[3] {
			b[0] ^= 1
		}
		return b, err
	}
	if _, err := FetchToFile(context.Background(), lying, tk, path, FetchOptions{}); !errors.Is(err, store.ErrBodyMismatch) {
		t.Fatalf("got %v, want store.ErrBodyMismatch", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("a failed fetch left %d file(s) behind, first %q", len(entries), entries[0].Name())
	}

	if _, err := FetchToFile(context.Background(), from(st), tk, path, FetchOptions{}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("file content differs (%v)", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("%d files after success, want only the output", len(entries))
	}
	if _, err := FetchToFile(context.Background(), from(st), tk, path, FetchOptions{}); !errors.Is(err, ErrExists) {
		t.Fatalf("overwrite: got %v, want ErrExists", err)
	}
}

func TestALengthCapIsEnforcedBeforeAnyPieceIsFetched(t *testing.T) {
	st := store.NewMemStore()
	tk, _ := mustShare(t, st, pattern(5000), Options{PieceSize: 1024})
	c := &counting{inner: from(st)}
	_, err := Fetch(context.Background(), c.source(), tk, io.Discard, FetchOptions{MaxLength: 4999})
	if !errors.Is(err, ErrTooLarge) || c.total != 1 {
		t.Fatalf("got %v after %d requests; want ErrTooLarge after the manifest alone", err, c.total)
	}
	if _, err := Fetch(context.Background(), from(st), tk, io.Discard, FetchOptions{MaxLength: 5000}); err != nil {
		t.Fatalf("a file exactly at the cap was refused: %v", err)
	}
}

func TestACancelledContextStopsTheFetch(t *testing.T) {
	st := store.NewMemStore()
	tk, _ := mustShare(t, st, pattern(10*1024), Options{PieceSize: 1024})
	ctx, cancel := context.WithCancel(context.Background())
	c := &counting{inner: from(st)}
	src := func(ctx2 context.Context, cid [32]byte) ([]byte, error) {
		if c.total == 3 {
			cancel()
		}
		return c.source()(ctx2, cid)
	}
	_, err := Fetch(ctx, src, tk, io.Discard, FetchOptions{})
	if !errors.Is(err, context.Canceled) || c.total > 5 {
		t.Fatalf("got %v after %d requests", err, c.total)
	}
}

func TestTicketsRoundTripAndRefuseEverythingElse(t *testing.T) {
	var tk Ticket
	for i := range tk.SwarmID {
		tk.SwarmID[i] = byte(i)
		tk.Key[i] = byte(200 - i)
	}
	bin := tk.Marshal()
	if len(bin) != TicketSize || TicketSize != 65 {
		t.Fatalf("binary ticket is %d bytes", len(bin))
	}
	if back, err := UnmarshalTicket(bin); err != nil || back != tk {
		t.Fatalf("binary round trip: %v", err)
	}
	if back, err := ParseTicket(tk.String()); err != nil || back != tk {
		t.Fatalf("text round trip: %v", err)
	}
	s := tk.String()
	for name, bad := range map[string]string{
		"empty":            "",
		"no prefix":        s[len(ticketPrefix):],
		"other version":    "spore-swarm-2:" + s[len(ticketPrefix):],
		"short":            s[:len(s)-2],
		"long":             s + "00",
		"uppercase":        ticketPrefix + "AB" + s[len(ticketPrefix)+2:],
		"not hex":          s[:len(s)-1] + "g",
		"trailing space":   s + " ",
		"leading space":    " " + s,
		"trailing newline": s + "\n",
	} {
		if _, err := ParseTicket(bad); !errors.Is(err, ErrTicket) {
			t.Errorf("%s: got %v, want ErrTicket", name, err)
		}
	}
	for name, bad := range map[string][]byte{
		"empty": nil, "short": bin[:64], "long": append(append([]byte(nil), bin...), 0),
		"version 0": append([]byte{0}, bin[1:]...), "version 2": append([]byte{2}, bin[1:]...),
	} {
		if _, err := UnmarshalTicket(bad); !errors.Is(err, ErrTicket) {
			t.Errorf("binary %s: got %v, want ErrTicket", name, err)
		}
	}
}

// patternReader yields n bytes of the pattern without holding them.
type patternReader struct{ pos, n int64 }

func (p *patternReader) Read(b []byte) (int, error) {
	if p.pos >= p.n {
		return 0, io.EOF
	}
	k := int64(len(b))
	if k > p.n-p.pos {
		k = p.n - p.pos
	}
	for i := int64(0); i < k; i++ {
		b[i] = byte((p.pos + i) % 251)
	}
	p.pos += k
	return int(k), nil
}

// hashingWriter checks the output against the pattern without holding it.
type hashingWriter struct {
	pos int64
	bad bool
}

func (h *hashingWriter) Write(b []byte) (int, error) {
	for i := range b {
		if b[i] != byte((h.pos+int64(i))%251) {
			h.bad = true
		}
	}
	h.pos += int64(len(b))
	return len(b), nil
}

// Sharing and fetching hold a few pieces in memory, not the file. The size is
// 64 MiB by default so the suite stays quick; SPORE_SWARM_BIG_MIB=1024 runs the
// 1 GiB case the plan's gate names. The heap is sampled inside the store's Put
// and the fetch's Write, the two places a piece is live.
func TestMemoryIsBoundedByThePieceSizeNotTheFile(t *testing.T) {
	mib := int64(64)
	if v := os.Getenv("SPORE_SWARM_BIG_MIB"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			t.Fatalf("SPORE_SWARM_BIG_MIB=%q", v)
		}
		mib = n
	}
	total := mib<<20 + 12345
	dir := t.TempDir()
	disk, err := store.NewDiskStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak uint64
	sample := func() {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapAlloc > peak {
			peak = ms.HeapAlloc
		}
	}
	sampled := &samplingStore{Store: disk, sample: sample}
	start := time.Now()
	tk, m, err := Share(sampled, &patternReader{n: total}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	shareTime := time.Since(start)
	if m.Length != uint64(total) {
		t.Fatalf("shared %d bytes, want %d", m.Length, total)
	}
	start = time.Now()
	w := &hashingWriter{}
	if _, err := Fetch(context.Background(), from(disk), tk, &sampledWriter{w, sample}, FetchOptions{}); err != nil {
		t.Fatal(err)
	}
	if w.bad || w.pos != total {
		t.Fatalf("fetched %d bytes, pattern intact: %v", w.pos, !w.bad)
	}
	grown := int64(peak) - int64(base.HeapAlloc)
	limit := int64(8 * DefaultPieceSize)
	t.Logf("%d MiB: share %.1fs, fetch %.1fs, peak heap growth %.1f MiB (limit %d MiB), %d pieces",
		mib, shareTime.Seconds(), time.Since(start).Seconds(), float64(grown)/(1<<20), limit>>20, len(m.Pieces))
	if grown > limit {
		t.Fatalf("heap grew by %d MiB for a %d MiB file; the limit is %d MiB whatever the file size",
			grown>>20, mib, limit>>20)
	}
}

type samplingStore struct {
	store.Store
	sample func()
}

func (s *samplingStore) Put(cid [32]byte, body []byte, d time.Time) error {
	s.sample()
	return s.Store.Put(cid, body, d)
}

type sampledWriter struct {
	w      io.Writer
	sample func()
}

func (s *sampledWriter) Write(b []byte) (int, error) {
	s.sample()
	return s.w.Write(b)
}

func FuzzDecodeManifest(f *testing.F) {
	good, _ := (&Manifest{PieceSize: 1024, Length: 2500, Name: "a.txt", Pieces: make([][32]byte, 3)}).Encode()
	f.Add(good)
	f.Add(good[:len(good)-1])
	f.Add([]byte(manifestMagic))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := DecodeManifest(b)
		if err != nil {
			return
		}
		// Anything accepted is canonical: it re-encodes to the same bytes.
		again, err := m.Encode()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("accepted a manifest that does not re-encode to itself (%v)", err)
		}
	})
}

func FuzzParseTicket(f *testing.F) {
	f.Add(Ticket{}.String())
	f.Add("spore-swarm-1:")
	f.Fuzz(func(t *testing.T, s string) {
		tk, err := ParseTicket(s)
		if err == nil && tk.String() != s {
			t.Fatalf("accepted %q, which is not the canonical text of the ticket it parsed to", s)
		}
	})
}

// A holder that answers with arbitrary bytes can make a fetch fail and nothing
// else: no panic, and no output that did not verify.
func FuzzHostileHolder(f *testing.F) {
	data := pattern(3*1024 + 9)
	st := store.NewMemStore()
	tk, m, err := Share(st, bytes.NewReader(data), Options{PieceSize: 1024})
	if err != nil {
		f.Fatal(err)
	}
	manifestCT, _ := st.Get(tk.SwarmID)
	f.Add(uint8(0), manifestCT)
	f.Add(uint8(2), []byte("junk"))
	f.Fuzz(func(t *testing.T, which uint8, answer []byte) {
		targets := append([][32]byte{tk.SwarmID}, m.Pieces...)
		target := targets[int(which)%len(targets)]
		src := func(_ context.Context, cid [32]byte) ([]byte, error) {
			if cid == target {
				return answer, nil
			}
			return st.Get(cid)
		}
		var out bytes.Buffer
		// The window size rides on the same byte, so the parallel path is
		// fuzzed too: 1, 2, 3 or 4 pieces in flight.
		_, err := Fetch(context.Background(), src, tk, &out, FetchOptions{Parallel: 1 + int(which>>4)%4})
		honest, _ := st.Get(target)
		if bytes.Equal(answer, honest) {
			if err != nil || !bytes.Equal(out.Bytes(), data) {
				t.Fatalf("the honest answer was refused: %v", err)
			}
			return
		}
		if err == nil {
			t.Fatal("a fetch succeeded on an answer that is not the stored body")
		}
		if !bytes.HasPrefix(data, out.Bytes()) {
			t.Fatal("output contains bytes that are not a prefix of the file")
		}
	})
}

// The padding after the last real byte is part of the format: it is zero. A
// final piece sealed by a key holder with anything else in it is refused, so
// padding cannot carry a second message past a reader that trusts the length.
func TestNonZeroPaddingIsRefused(t *testing.T) {
	st := store.NewMemStore()
	tk, m := mustShare(t, st, pattern(100), Options{PieceSize: 1024})
	pk, _, err := deriveKeys(tk.Key)
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, PadBucket)
	copy(body, pattern(100))
	body[PadBucket-1] = 0x42
	ct, err := crypto.SealAAD(body, pk, pieceNonce(0), pieceAAD(0, true, 100))
	if err != nil {
		t.Fatal(err)
	}
	cid := crypto.CID(ct)
	if err := st.Put(cid, ct, time.Time{}); err != nil {
		t.Fatal(err)
	}
	f := *m
	f.Pieces = [][32]byte{cid}
	var out bytes.Buffer
	_, err = Fetch(context.Background(), from(st), reseal(t, st, tk, &f), &out, FetchOptions{})
	if !errors.Is(err, ErrPieceAuth) || out.Len() != 0 {
		t.Fatalf("got %v with %d bytes written, want ErrPieceAuth and nothing written", err, out.Len())
	}
}

// sizeCapped refuses a body over its limit, the way the HTTP mailbox's read
// cap or nostr's DefaultMaxBody do, but on the write leg so the test can see it.
type sizeCapped struct {
	store.Store
	max int
}

func (s sizeCapped) Put(cid [32]byte, body []byte, d time.Time) error {
	if len(body) > s.max {
		return errors.New("over the cap")
	}
	return s.Store.Put(cid, body, d)
}

func TestABodyCapIsEnforcedForPiecesAndTheManifest(t *testing.T) {
	const cap = 4096 // one 3 KiB piece seals to 3088 bytes; the manifest lists at most 126 addresses
	ps := uint32(3 * 1024)
	limit := manifestPieceLimit(cap, 0)
	if limit != uint64((cap-tagSize-manifestFixedSize)/32) || MaxFileFor(cap, ps, 0) != limit*uint64(ps) {
		t.Fatalf("limit %d, MaxFileFor %d", limit, MaxFileFor(cap, ps, 0))
	}

	// Exactly at the limit: shares, every body fits, and it fetches back.
	st := sizeCapped{store.NewMemStore(), cap}
	data := pattern(int(MaxFileFor(cap, ps, 0)))
	tk, m, err := Share(st, bytes.NewReader(data), Options{PieceSize: ps, MaxBody: cap})
	if err != nil || uint64(len(m.Pieces)) != limit {
		t.Fatalf("a file exactly at the limit: %v", err)
	}
	var out bytes.Buffer
	if _, err := Fetch(context.Background(), from(st), tk, &out, FetchOptions{}); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("fetch at the limit: %v", err)
	}

	// One byte over: refused with ErrBodyCap, and nothing is left behind.
	st2 := store.NewMemStore()
	_, _, err = Share(sizeCapped{st2, cap}, bytes.NewReader(pattern(len(data)+1)), Options{PieceSize: ps, MaxBody: cap})
	if !errors.Is(err, ErrBodyCap) || st2.Len() != 0 {
		t.Fatalf("one byte over: got %v with %d bodies left, want ErrBodyCap and none", err, st2.Len())
	}

	// A name makes the manifest larger, so the limit drops.
	if manifestPieceLimit(cap, 200) >= limit {
		t.Fatal("a 200-byte name did not lower the piece limit")
	}

	// A piece too large to seal under the cap is refused before anything is read.
	r := &failingReader{after: 0}
	if _, _, err := Share(store.NewMemStore(), r, Options{PieceSize: 4096, MaxBody: cap}); !errors.Is(err, ErrBodyCap) {
		t.Fatalf("piece over the cap: got %v, want ErrBodyCap", err)
	}
	if MaxFileFor(cap, 4096, 0) != 0 {
		t.Fatal("MaxFileFor reports room for a piece that does not fit")
	}
}
