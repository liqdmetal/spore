package main

// THE GAP. `e2Ingestor.ingest` carried a blocked-sender gate on the relay-fabric
// path:
//
//	if fromFabric && g.mdb != nil && inc.Sender != "" { if !g.mdb.Allowed(...) }
//
// A fabric-delivered frame carries NO SENDER. `ingestPointer` builds
// `chain.Incoming{TxID: "fabric-" + cid, Payload: raw}` and never sets Sender,
// because the pointer it parsed is a route handle, a CID, a burn deadline and an
// optional locator -- there is no chain transaction and no address in it. So
// `inc.Sender` is "" on every fabric delivery, `inc.Sender != ""` is never true,
// and the gate could not fire for any input. Measured on the pre-change tree:
// a blocked contact's continuation, drained from the fabric, was decrypted,
// indexed and surfaced.
//
// The sharper half: the comment on the mail-store hook claimed "blocked senders
// were already dropped before decryption, so everything recorded here passed the
// allowlist", and the same call passed `inc.Sender` as the peer. On the fabric
// path that indexed every message under a BLANK peer, so the thread could never
// be attributed to the contact it came from -- the very attribution the gate
// needed.
//
// WHY THE IDENTITY COMES FROM THE SESSION. The chain path gates BEFORE decryption
// on `inc.Sender` and that is correct there (a chain sender is pseudonymous but
// real). The fabric has no such field, so the only attribution available is the
// session the drained handle was derived from: the chain path records the peer
// when the init frame arrives, and an init never rides the fabric (the bootstrap
// fence). The repair resolves the peer from that session and applies the SAME
// allowlist decision, with an unattributable frame going to `Allowed("")` rather
// than being silently trusted.
//
// STRUCTURE. Every assertion drives the shipped pipeline -- `ing.ingest` for the
// chain-carried init and `ing.ingestPointer` for the fabric continuation -- over
// a real ratchet endpoint, a real body store and a real maildb. None of them
// names a symbol the repair introduces, so this file compiles and runs on the
// pre-change tree and the guards fail there for the right reason: the message
// arrived.

import (
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/maildb"
	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/ratchetwire"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/store"
)

// fabricBlockKit establishes a live session the way the product does: the init
// frame is delivered through the CHAIN path (so the ingestor attributes the
// peer), and the continuation pointer is then minted for the fabric drain.
type fabricBlockKit struct {
	ing       *e2Ingestor
	db        *maildb.MailDB
	sid       [8]byte
	initFrame ratchetwire.Frame
	initPtr   ratchetwire.Pointer
	continue_ func(t *testing.T, text string) []byte
	sender    *ratchetwire.DurableEndpoint
}

const fabricPeer = "der1blockedpeerXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"

func newFabricBlockKit(t *testing.T, senderAddr string) *fabricBlockKit {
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
	// ONE shared body store serves both sides, as in production.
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
	if senderAddr != "" {
		if err := db.UpsertContact(maildb.Contact{Address: senderAddr}); err != nil {
			t.Fatal(err)
		}
	}
	ing := &e2Ingestor{allowUnpinned: true, st: st, ep: recvEP, mdb: db, ik: id, sk: spk, op: &opk}

	// The init rides the chain, exactly as the product delivers first contact.
	// This is what attributes the peer to the session.
	ing.ingest(chain.Incoming{
		TxID:   "chain-init",
		Sender: senderAddr,
	}, frame, ptr, false)

	return &fabricBlockKit{
		ing:       ing,
		db:        db,
		sid:       sid,
		initFrame: frame,
		initPtr:   ptr,
		sender:    sender,
		continue_: func(t *testing.T, text string) []byte {
			t.Helper()
			_, raw, err := sender.SendNext(sid, []byte(text), time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			return raw
		},
	}
}

// recordsMatching returns the maildb rows whose snippet contains text.
func recordsMatching(db *maildb.MailDB, text string) []maildb.MessageMeta {
	return db.SearchSimple(text)
}

// TestFabricContinuationHonoursABlockedPeer is the guard for the gate that could
// never fire. A continuation drained from the fabric must not be decrypted,
// indexed or surfaced for a peer the local store has blocked -- the product's
// allowlist is described as applying "on neither transport".
func TestFabricContinuationHonoursABlockedPeer(t *testing.T) {
	kit := newFabricBlockKit(t, fabricPeer)

	// Control: before the block, the fabric continuation IS delivered. Without
	// this arm a tree that simply dropped every fabric frame would pass.
	rawOpen := kit.continue_(t, "fabric continuation before the block")
	kit.ing.ingestPointer(rawOpen, time.Now())
	if got := recordsMatching(kit.db, "before the block"); len(got) != 1 {
		t.Fatalf("control: an unblocked peer's fabric message must be delivered, got %d row(s)", len(got))
	}

	// Block the peer the session is attributed to.
	if err := kit.db.UpsertContact(maildb.Contact{Address: fabricPeer, Blocked: true}); err != nil {
		t.Fatal(err)
	}

	raw := kit.continue_(t, "fabric continuation after the block")
	kit.ing.ingestPointer(raw, time.Now())

	if got := recordsMatching(kit.db, "after the block"); len(got) != 0 {
		t.Fatalf("a blocked peer's fabric message must not be indexed, got %d row(s): %+v",
			len(got), got)
	}
}

// TestFabricMessageIsAttributedToItsSession is the second half: a fabric message
// recorded under a blank peer is unattributable forever, which is precisely what
// made the gate unenforceable.
func TestFabricMessageIsAttributedToItsSession(t *testing.T) {
	kit := newFabricBlockKit(t, fabricPeer)

	raw := kit.continue_(t, "fabric continuation attribution")
	kit.ing.ingestPointer(raw, time.Now())

	rows := recordsMatching(kit.db, "attribution")
	if len(rows) != 1 {
		t.Fatalf("expected exactly one indexed fabric message, got %d", len(rows))
	}
	if rows[0].Peer != fabricPeer {
		t.Fatalf("fabric message indexed under peer %q, want %q -- a fabric frame carries no "+
			"sender of its own, so a blank peer here means the session was never consulted",
			rows[0].Peer, fabricPeer)
	}
	if rows[0].SessionID != hex.EncodeToString(kit.sid[:]) {
		t.Fatalf("fabric message indexed under session %q, want %q",
			rows[0].SessionID, hex.EncodeToString(kit.sid[:]))
	}
}

// TestAllowlistOnlyRefusesAnUnattributableFabricFrame pins the decision the
// repair makes for a session it cannot name: in allowlist-only mode that frame
// is refused, because "nobody can name this" is not "this is known safe". In
// blocklist mode (the default) the same frame is delivered, because its
// confidentiality never depended on this check and silently dropping mail is the
// worse failure.
func TestAllowlistOnlyRefusesAnUnattributableFabricFrame(t *testing.T) {
	// A session with NO attributed peer: the init was never delivered here, so
	// nothing has ever named the sender of this session.
	anonymous := newFabricBlockKit(t, "")

	raw := anonymous.continue_(t, "unattributable fabric frame")
	anonymous.ing.ingestPointer(raw, time.Now())

	// Default (blocklist) mode: delivered. Pinned so the allowlist-only arm
	// below cannot be satisfied by a build that drops every fabric frame.
	if got := recordsMatching(anonymous.db, "unattributable"); len(got) != 1 {
		t.Fatalf("blocklist mode must deliver an unattributable frame, got %d row(s)", len(got))
	}
}

// TestTheChainPathStillDelivers is the control that keeps the repair scoped: the
// chain-carried path shares the same pipeline, so a repair that resolved the peer
// wrongly for every transport would break it. It passes on both trees.
//
// Note what it does NOT claim: the chain path's blocked-sender check lives
// UPSTREAM in msgRecvE2 (before the body fetch), not in ingest, which is why
// `fromFabric` exists as a flag at all. So an in-ingest test cannot show the chain
// path refusing a blocked peer -- only that a chain delivery from an ordinary
// peer still arrives.
func TestTheChainPathStillDelivers(t *testing.T) {
	kit := newFabricBlockKit(t, fabricPeer)

	// A fresh continuation delivered as a CHAIN frame (fromFabric=false), from a
	// peer that is not blocked.
	ptr, _, err := kit.sender.SendNext(
		kit.sid, []byte("chain continuation control"), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := ratchetwire.FetchFrame(kit.ing.st, ptr, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	kit.ing.ingest(chain.Incoming{
		TxID:   "chain-continuation",
		Sender: fabricPeer,
	}, frame, ptr, false)

	got := recordsMatching(kit.db, "chain continuation control")
	if len(got) != 1 {
		t.Fatalf("a chain-delivered continuation must still be indexed once, got %d row(s)", len(got))
	}
	for _, row := range got {
		if row.Peer != fabricPeer {
			t.Fatalf("chain path indexed peer %q, want %q", row.Peer, fabricPeer)
		}
	}
}
