package main

import (
	"encoding/hex"
	"testing"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/maildb"
	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/secure"
)

func TestE2ReceiveRequiresMatchingVerifiedPinnedContact(t *testing.T) {
	id, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	spk, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ratchet.BuildBundle(id.Priv, spk.Priv, 1, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := secure.SigPubOf(id.Priv)
	if err != nil {
		t.Fatal(err)
	}
	db, err := maildb.Open(t.TempDir() + "/mail.json")
	if err != nil {
		t.Fatal(err)
	}
	peerIK := bundle.IKPub
	if ok, err := (&e2Ingestor{mdb: db}).pinnedPeerIdentity(peerIK); err != nil || ok {
		t.Fatalf("empty maildb accepted E2 peer without a pinned contact: ok=%v err=%v", ok, err)
	}
	if err := db.UpsertContact(maildb.Contact{Address: "alice", Pinned: hex.EncodeToString(sig), Bundle: bundle}); err != nil {
		t.Fatal(err)
	}
	if ok, err := (&e2Ingestor{mdb: db}).pinnedPeerIdentity(peerIK); err != nil || !ok {
		t.Fatalf("verified pinned contact was refused: ok=%v err=%v", ok, err)
	}
	peerIK[0] ^= 0xff
	if ok, err := (&e2Ingestor{mdb: db}).pinnedPeerIdentity(peerIK); err != nil || ok {
		t.Fatalf("unlisted peer identity accepted: ok=%v err=%v", ok, err)
	}
}
