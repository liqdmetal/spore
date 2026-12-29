package main

// THE DEFECT. `e2Ingestor.ingest` names each saved body with a DISPLAY helper:
//
//	if err := os.WriteFile(filepath.Join(g.outDir, shortTx(inc.TxID)+".msg"), plain, 0600); err != nil {
//
// and `shortTx` (cmd/spore/main.go:1100) is a screen convenience -- it returns
// the first 16 characters plus a literal ellipsis:
//
//	func shortTx(txid string) string {
//		if len(txid) > 16 { return txid[:16] + "…" }
//		return txid
//	}
//
// TWO DEFECTS SHARE THAT ONE LINE, and both are measured below on the shipped
// pipeline.
//
// (1) A DISPLAY TRUNCATION IS NOT AN IDENTITY. Every txid longer than 16
// characters that shares its first 16 lands on the SAME filename, so the second
// message silently overwrites the first: the operator is told two bodies were
// saved and one exists on disk. Measured 2026-12-11 on this tree:
//
//	0x0123456789abcdefAAAA  ->  0x0123456789abcdef….msg
//	0x0123456789abcdefBBBB  ->  0x0123456789abcdef….msg   SAME FILE
//
// The fabric path makes it much worse, because `ingestPointer` mints its own
// txid as `"fabric-" + cidHex[:16]` (e2ingest.go:487) and shortTx then keeps
// only NINE hex characters of the CID -- 36 bits, a 50% collision at about
// 2^18 deliveries.
//
// (2) A TXID IS REMOTE-INFLUENCED AND WAS USED AS A PATH. `shortTx` returns its
// input verbatim whenever it is 16 characters or shorter, so a chain-supplied
// txid containing `../` or `..\` reaches `filepath.Join` intact and the write
// lands OUTSIDE `-out-dir` -- the directory the operator chose for decrypted
// bodies. `-out-dir` is the one surface whose whole purpose is to be the place
// decrypted plaintext goes, so a name that can leave it is a containment
// failure, not a naming nit.
//
// WHY THESE ARMS DRIVE `ingest`. The bug is in the shipped pipeline, so every
// arm builds a real ratchet session the way the product does (the construction
// `newFabricBlockKit` uses), delivers an init on the chain path and then
// delivers continuations under txids the test chooses. Nothing here names a
// symbol a repair introduces, so this file compiles on the PRE-CHANGE tree and
// the guards fail there for the right reason.
//
// WHAT IS NOT CLAIMED. This says nothing about whether decrypted bodies should
// persist in a directory at all -- there is no expiry on -out-dir output, which
// is the separate retention question the receipts prune (cf29c40) addressed for
// the ledger and not for this. The claim here is narrow: a name derived from a
// truncated display string cannot be an identity, and a name a remote field
// controls must not leave the directory it was told to write in.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/maildb"
	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/ratchetwire"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/store"
)

// outDirKit is a live E2 session whose sender side is exposed, so a test can
// mint as many continuations as it likes and deliver each under a txid it
// chooses.
type outDirKit struct {
	ing      *e2Ingestor
	st       *store.MemStore
	sender   *ratchetwire.DurableEndpoint
	sid      [8]byte
	outDir   string
	nextBody func(t *testing.T, text string) (ratchetwire.Pointer, ratchetwire.Frame)
}

func newOutDirKit(t *testing.T) *outDirKit {
	t.Helper()
	id := make([]byte, 32)
	spk := make([]byte, 32)
	for i := 0; i < 32; i++ {
		id[i], spk[i] = byte(1), byte(2)
	}
	var opk [32]byte
	for i := range opk {
		opk[i] = 3
	}
	sig, err := secure.SigPubOf(id)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ratchet.BuildBundle(id, spk, 1, &opk, 1)
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemStore()
	newEP := func() *ratchetwire.DurableEndpoint {
		t.Helper()
		states, err := ratchetwire.NewFileStateStore(t.TempDir(), make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		ep, err := ratchetwire.NewDurableEndpointWithExpiry(st, states, time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return ep
	}
	sender := newEP()
	recvEP := newEP()

	ptr, _, sid, err := sender.SendFirstSession(
		id, bundle, sig, []byte("handshake"), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := ratchetwire.FetchFrame(st, ptr, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	db, err := maildb.Open(filepath.Join(t.TempDir(), "mail.json"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	outDir := filepath.Join(root, "inbox")
	if err := os.MkdirAll(outDir, 0700); err != nil {
		t.Fatal(err)
	}
	ing := &e2Ingestor{allowUnpinned: true, st: st, ep: recvEP, mdb: db, ik: id, sk: spk, op: &opk, outDir: outDir}

	// The init rides the chain, exactly as first contact does in the product.
	ing.ingest(chain.Incoming{TxID: "chain-init", Sender: "der1peer"}, frame, ptr, false)

	return &outDirKit{
		ing:    ing,
		st:     st,
		sender: sender,
		sid:    sid,
		outDir: outDir,
		nextBody: func(t *testing.T, text string) (ratchetwire.Pointer, ratchetwire.Frame) {
			t.Helper()
			p, _, err := sender.SendNext(sid, []byte(text), time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			f, err := ratchetwire.FetchFrame(st, p, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			return p, f
		},
	}
}

// deliver mints one continuation and delivers it under the given txid.
func (k *outDirKit) deliver(t *testing.T, txid, text string) {
	t.Helper()
	p, f := k.nextBody(t, text)
	k.ing.ingest(chain.Incoming{TxID: txid, Sender: "der1peer"}, f, p, false)
}

// savedBodies returns the contents of every *.msg file under dir.
func savedBodies(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".msg") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

// bodiesHolding narrows savedBodies to the files whose contents mention any of
// the given markers, so an arm about two messages is not decided by whatever
// else the session fixture saved.
func bodiesHolding(t *testing.T, dir string, markers ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for name, body := range savedBodies(t, dir) {
		for _, m := range markers {
			if strings.Contains(body, m) {
				out[name] = body
				break
			}
		}
	}
	return out
}

// TestTwoBodiesSharingSixteenCharactersDoNotOverwriteEachOther is defect (1)'s
// own fixture: two DIFFERENT messages whose txids differ only past character 16.
func TestTwoBodiesSharingSixteenCharactersDoNotOverwriteEachOther(t *testing.T) {
	kit := newOutDirKit(t)

	// Premise, so this arm cannot pass on a tree where the txids never collided.
	a, b := "0x0123456789abcdefAAAA", "0x0123456789abcdefBBBB"
	if a[:16] != b[:16] {
		t.Fatalf("premise broken: the fixtures must share their first 16 characters")
	}
	if a == b {
		t.Fatalf("premise broken: the fixtures must be distinct txids")
	}

	kit.deliver(t, a, "FIRST-BODY")
	kit.deliver(t, b, "SECOND-BODY")

	// Count only the bodies this arm is about. The kit's chain init also saves
	// a body under its own txid, and counting every .msg file would make this
	// arm pass or fail on the fixture's bookkeeping instead of on the defect.
	bodies := bodiesHolding(t, kit.outDir, "FIRST-BODY", "SECOND-BODY")
	if len(bodies) != 2 {
		t.Fatalf("two distinct messages must leave two bodies on disk, got %d (%v)\n"+
			"a display truncation is not an identity: both txids share their first 16 "+
			"characters, so one body replaced the other and nothing said so",
			len(bodies), keysOf(bodies))
	}
	joined := strings.Join(valuesOf(bodies), "\n")
	if !strings.Contains(joined, "FIRST-BODY") {
		t.Fatalf("the FIRST body was destroyed by the second write; on disk: %v", keysOf(bodies))
	}
	if !strings.Contains(joined, "SECOND-BODY") {
		t.Fatalf("the SECOND body is missing; on disk: %v", keysOf(bodies))
	}
}

// TestTheSavedNameCarriesTheWholeTxid is the shape arm: whatever the naming
// convention becomes, a name that drops characters cannot separate two
// messages. Two txids differing only in their LAST character is the strongest
// form, since any prefix truncation of any length collides on that pair.
func TestTheSavedNameCarriesTheWholeTxid(t *testing.T) {
	kit := newOutDirKit(t)
	a := "0x0123456789abcdefAAAA0"
	b := "0x0123456789abcdefAAAA1"
	kit.deliver(t, a, "BODY-A")
	kit.deliver(t, b, "BODY-B")

	bodies := bodiesHolding(t, kit.outDir, "BODY-A", "BODY-B")
	if len(bodies) != 2 {
		t.Fatalf("txids differing only in the last character must get two files, got %d (%v)",
			len(bodies), keysOf(bodies))
	}
	for _, want := range []string{a, b} {
		found := false
		for name := range bodies {
			if strings.Contains(name, want) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("no saved name carries the whole txid %q; on disk: %v -- a name "+
				"that drops characters cannot distinguish two messages", want, keysOf(bodies))
		}
	}
}

// TestAHostileTxidCannotWriteOutsideTheOutDir is defect (2): a chain-supplied
// txid of 16 characters or fewer is returned verbatim by the display helper and
// reaches filepath.Join, so the decrypted body lands outside -out-dir.
func TestAHostileTxidCannotWriteOutsideTheOutDir(t *testing.T) {
	for _, hostile := range []string{
		"../../escaped",
		`..\..\escaped`,
		"../../escaped-a/b",
	} {
		kit := newOutDirKit(t)
		root := filepath.Dir(kit.outDir) // the directory -out-dir was chosen inside
		kit.deliver(t, hostile, "HOSTILE-BODY")

		// Nothing may appear above or beside the chosen directory.
		outside := map[string]bool{}
		for _, dir := range []string{root, filepath.Dir(root)} {
			for name, body := range savedBodies(t, dir) {
				if strings.Contains(body, "HOSTILE-BODY") {
					outside[name] = true
				}
			}
		}
		if len(outside) != 0 {
			t.Fatalf("txid %q wrote a decrypted body OUTSIDE -out-dir (%v); a "+
				"remote-influenced field used as a path lets the write leave the one "+
				"directory the operator chose for plaintext", hostile, keysOfBool(outside))
		}
	}
}

// TestAnEmptyTxidIsNotNamedDotMsg is the absent-as-zero arm. An empty txid
// shortens to itself, so the write produces the hidden filename ".msg" -- a
// decrypted body under a name that identifies nothing and is invisible to a
// plain listing.
func TestAnEmptyTxidIsNotNamedDotMsg(t *testing.T) {
	kit := newOutDirKit(t)
	kit.deliver(t, "", "NO-TXID-BODY")

	for name, body := range savedBodies(t, kit.outDir) {
		if strings.Contains(body, "NO-TXID-BODY") && strings.TrimSuffix(name, ".msg") == "" {
			t.Fatalf("a message with no txid was saved as the hidden file %q; an "+
				"absent identity must not become a name that hides the body", name)
		}
	}
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func valuesOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func keysOfBool(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
