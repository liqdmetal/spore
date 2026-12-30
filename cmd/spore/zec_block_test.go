package main

import (
	"bytes"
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

// Zallet does not report a sender. The block must apply to the pinned
// identity before either a first contact or a continuation consumes state.
func TestZecBlockedPinnedContact(t *testing.T) {
	st := store.NewMemStore()
	endpoint := func() *ratchetwire.DurableEndpoint {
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
	sender, receiver := endpoint(), endpoint()
	db, err := maildb.Open(filepath.Join(t.TempDir(), "mail.json"))
	if err != nil {
		t.Fatal(err)
	}
	contact := func(name string, seed byte) (maildb.Contact, []byte, []byte, []byte) {
		t.Helper()
		id, spk := bytes.Repeat([]byte{seed}, 32), bytes.Repeat([]byte{seed + 1}, 32)
		sig, err := secure.SigPubOf(id)
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := ratchet.BuildBundle(id, spk, 1, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		return maildb.Contact{Address: name, Pinned: hex.EncodeToString(sig), Bundle: bundle}, id, spk, sig
	}
	alice, ik, _, _ := contact("alice", 1)
	bob, bik, bsk, pin := contact("bob", 3)
	ing := &e2Ingestor{shielded: true, st: st, ep: receiver, mdb: db, ik: bik, sk: bsk}
	deadline := time.Now().Add(time.Hour)
	ptr, _, sid, err := sender.SendFirstSession(ik, bob.Bundle, pin, []byte("initial"), deadline)
	if err != nil {
		t.Fatal(err)
	}
	for i, text := range []string{"initial", "continuation"} {
		if i > 0 {
			ptr, _, err = sender.SendNext(sid, []byte(text), deadline)
			if err != nil {
				t.Fatal(err)
			}
		}
		frame, err := ratchetwire.FetchFrame(st, ptr, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, blocked := range []bool{true, false} {
			alice.Blocked = blocked
			if err := db.UpsertContact(alice); err != nil {
				t.Fatal(err)
			}
			ing.ingest(chain.Incoming{TxID: text}, frame, ptr, false)
			if blocked {
				if len(db.Messages()) != i || (i == 0 && receiver.Sessions.Get(sid) != nil) {
					t.Fatalf("blocked %s changed receiver state", text)
				}
				continue
			}
			// Deliver the identical frame after unblocking. A consumed message key
			// would prevent this control from decrypting and indexing the message.
			rows := db.SearchSimple(text)
			if len(rows) != 1 || rows[0].Peer != alice.Address {
				t.Fatalf("unblocked %s missing or misattributed", text)
			}
		}
	}
}
