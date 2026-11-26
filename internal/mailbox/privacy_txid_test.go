// Pins for bar 4 (data-at-rest): privacy mode blanked the label and kept the
// pointer that resolves to the same identity.
//
// THE GAP THIS CLOSES
// -------------------
// SetNoSenderLog exists so a HOSTED mailbox operator "cannot tell WHO sent each
// message" (mailbox.go, the noSenderLog field comment). sanitize() blanks
// Message.Sender and Message.SenderSigPub before the record is persisted.
//
// It did not touch Message.TxID, and on the two public chains this product
// ships the txid IS the sender:
//
//	internal/evm/scanner.go:60     Sender: tx.From
//	internal/solana/solana.go:202  Sender: pubkeyBytesToBase58(m.From[:])
//
// The operator has the mailbox key. `mailbox host` opens every user dir with
// mailbox.Open(dir, nil), which loads <dir>/key off the operator's own disk, and
// the message log is encrypted with a key derived from that same scalar — so
// "encrypted at rest" stops nobody who runs the service. MEASURED 2026-12-03 at
// a10caa4 with noSenderLog ON, one real signed delivery through Deliver:
//
//	Sender="" SigPub="" SignerWithheld=false TxID="0xdeadbeefcafe1234"
//
// The two fields the promise names were blanked; the one field that resolves to
// the sender on any public explorer was kept verbatim. MODEL_B_SERVICE.md sells
// this as "who sent what (privacy mode blanks Sender)" and the checklist as
// "no Sender in hosted log" — true of the field, false of the record.
//
// WHAT IS NOT CLAIMED. This does not make the hosted path metadata-private:
// timing, volume, arrival order and the chain itself remain visible, which is
// what P2-1 says the buyer must be told. It removes one retained link.
//
// THE HARD PART IS THAT THE TXID CANNOT JUST BE DROPPED. It is the delivery key
// (keyOf: TxID, else CID), so a record stored without one makes every
// redelivery append a DUPLICATE line — the failure spore already paid for once
// in Trim. So the fix keeps a deterministic surrogate: HMAC-SHA256 over a
// per-mailbox salt derived from the same scalar, under its own HKDF info. Same
// input, same key => same surrogate, so de-duplication and lookup by the REAL
// txid both keep working while the stored record holds nothing that resolves.
//
// CONTROLS. A fix that simply stopped recording anything would pass the guards
// and destroy delivery, so the same file proves: a redelivery is still refused,
// Get(real txid) still finds the message, a local mailbox keeps the txid, and
// two different txids get different surrogates.
//
// Every guard FAILS on the pre-fix tree. The controls pass on BOTH.
package mailbox

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/whisper"
)

// The real-looking txid used throughout: it is what an EVM backend supplies,
// and it is the value that resolves to the sender on a public explorer.
const probeTxID = "0xdeadbeefcafe1234"

func deliverOne(t *testing.T, m *Mailbox, txid, body string) []Message {
	t.Helper()
	inc := chain.Incoming{
		TxID:    txid,
		Sender:  "0xAliceOnChain",
		Payload: whisper.EncodeTextCanonical(body),
	}
	if _, err := m.Deliver(context.Background(), inc,
		whisper.CanonicalCodec{}, nil); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	all, err := m.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	return all
}

func openBox(t *testing.T, privacy bool) *Mailbox {
	t.Helper()
	m, err := Open(filepath.Join(t.TempDir(), "mb"), nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if privacy {
		m.SetNoSenderLog(true)
	}
	return m
}

// ---------------------------------------------------------------- guards ---

func TestPrivacyModeDoesNotRetainTheChainTxID(t *testing.T) {
	// THE GUARD. Fails at a10caa4: the record still holds probeTxID verbatim.
	m := openBox(t, true)
	all := deliverOne(t, m, probeTxID, "hi")

	if len(all) != 1 {
		t.Fatalf("want 1 message, got %d", len(all))
	}
	if all[0].TxID == probeTxID {
		t.Fatalf("privacy mode retained the raw chain txid %q, which on EVM and "+
			"Solana resolves to the sender on any public explorer", all[0].TxID)
	}
	if strings.Contains(strings.ToLower(all[0].TxID), "deadbeef") {
		t.Fatalf("the retained txid still carries the raw identifier: %q", all[0].TxID)
	}
	if all[0].TxID == "" {
		t.Fatal("the txid was DROPPED rather than replaced: keyOf then falls back " +
			"to CID and redelivery appends duplicates")
	}
}

func TestPrivacyModeMarksThatTheTxIDWasReplaced(t *testing.T) {
	// THE GUARD on the marker. A reader holding this record must be able to tell
	// "we de-identified this" from "this mailbox never had a txid".
	m := openBox(t, true)
	all := deliverOne(t, m, probeTxID, "hi")

	// Read the SERIALIZED shape rather than the Go field, so this guard compiles
	// on the pre-fix tree too and therefore actually RUNS there. A guard that
	// fails to compile is not a red guard, it is a broken build.
	raw, err := json.Marshal(all[0])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"txid_withheld":true`) {
		t.Fatalf("the txid was replaced but the stored record does not say so: %s", raw)
	}
	// The surrogate is opaque: 64 hex chars from HMAC-SHA256, nothing else.
	if len(all[0].TxID) != 64 {
		t.Fatalf("surrogate has length %d, want 64 hex chars: %q",
			len(all[0].TxID), all[0].TxID)
	}
}

func TestControlPrivacyModeStillBlanksTheOtherTwoFields(t *testing.T) {
	// CONTROL, not a guard. Filed under guards in the first draft and it PASSED
	// on the pre-fix tree -- which is the definition of a control wearing a
	// guard's name. Those two fields were already blanked at a10caa4; this arm
	// exists so a later edit cannot repair the txid leak by un-repairing the
	// sibling fields, and it must stay green on both trees to mean that.
	m := openBox(t, true)
	all := deliverOne(t, m, probeTxID, "hi")

	if all[0].Sender != "" {
		t.Fatalf("Sender retained under privacy mode: %q", all[0].Sender)
	}
	if all[0].SenderSigPub != "" {
		t.Fatalf("SenderSigPub retained under privacy mode: %q", all[0].SenderSigPub)
	}
}

func TestPrivacyModeDoesNotLeakTheTxIDToDisk(t *testing.T) {
	// THE GUARD at the storage layer, not the struct. The log is encrypted, so
	// this reads the DECRYPTED view the operator can produce with their own key;
	// a ciphertext grep would pass no matter what was written.
	m := openBox(t, true)
	deliverOne(t, m, probeTxID, "hi")

	path := filepath.Join(m.Dir(), msgsFile)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the message log was not written: %v", err)
	}
	all, err := m.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, msg := range all {
		if strings.Contains(strings.ToLower(msg.TxID), "deadbeef") {
			t.Fatalf("a stored record still resolves to the sender: %q", msg.TxID)
		}
	}
}

// --------------------------------------------------------------- controls ---

func TestControlRedeliveryIsStillRefusedUnderPrivacy(t *testing.T) {
	// CONTROL. Passing on both trees: dedupe must survive the change. A fix that
	// dropped the txid outright would append a duplicate here.
	m := openBox(t, true)
	deliverOne(t, m, probeTxID, "first")
	all := deliverOne(t, m, probeTxID, "second")

	if len(all) != 1 {
		t.Fatalf("redelivery appended a duplicate under privacy mode: %d records", len(all))
	}
}

func TestControlLookupByRealTxIDStillWorksUnderPrivacy(t *testing.T) {
	// CONTROL. The caller holds the txid they read off the chain; the surrogate
	// must not make their own message unfindable.
	m := openBox(t, true)
	deliverOne(t, m, probeTxID, "hi")

	got, err := m.Get(probeTxID)
	if err != nil {
		t.Fatalf("Get(real txid) failed under privacy mode: %v", err)
	}
	if got == nil || got.Text != "hi" {
		t.Fatalf("Get(real txid) did not return the message: %+v", got)
	}
}

func TestControlALocalMailboxKeepsTheTxID(t *testing.T) {
	// CONTROL. The privacy policy is opt-in; a personal mailbox keeps routing
	// metadata, and this direction must not be broken by the fix.
	m := openBox(t, false)
	all := deliverOne(t, m, probeTxID, "hi")

	if all[0].TxID != probeTxID {
		t.Fatalf("local mailbox lost its txid: %q", all[0].TxID)
	}
	if raw, err := json.Marshal(all[0]); err == nil &&
		strings.Contains(string(raw), `"txid_withheld"`) {
		t.Fatalf("local mailbox marked its txid as withheld: %s", raw)
	}
	if all[0].Sender != "0xAliceOnChain" {
		t.Fatalf("local mailbox lost its chain sender: %q", all[0].Sender)
	}
}

func TestControlDifferentTxIDsGetDifferentSurrogates(t *testing.T) {
	// CONTROL. A constant surrogate would de-duplicate every message into one.
	m := openBox(t, true)
	all := deliverOne(t, m, probeTxID, "one")
	all = deliverOne(t, m, "0xfeedface00000001", "two")

	if len(all) != 2 {
		t.Fatalf("two distinct txids collapsed to %d record(s)", len(all))
	}
	if all[0].TxID == all[1].TxID {
		t.Fatal("two distinct txids produced the same surrogate")
	}
}

func TestControlTheSurrogateIsStableAcrossReopens(t *testing.T) {
	// CONTROL. The salt is derived from the mailbox scalar, not from a random
	// value minted per process: a restart must not orphan every stored record's
	// delivery key, or every message would be redelivered as new.
	dir := filepath.Join(t.TempDir(), "mb")
	first, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	first.SetNoSenderLog(true)
	deliverOne(t, first, probeTxID, "hi")
	stored := mustList(t, first)[0].TxID

	reopened, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	reopened.SetNoSenderLog(true)
	all := deliverOne(t, reopened, probeTxID, "hi again")

	if len(all) != 1 {
		t.Fatalf("reopening the mailbox lost dedupe: %d records", len(all))
	}
	if all[0].TxID != stored {
		t.Fatalf("the surrogate changed across a reopen: %q -> %q", stored, all[0].TxID)
	}
}

func mustList(t *testing.T, m *Mailbox) []Message {
	t.Helper()
	all, err := m.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	return all
}
