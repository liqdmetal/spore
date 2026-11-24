// Pins for the Model-B hosted-mailbox metadata contract.
//
// THE GAP THIS CLOSES
// -------------------
// SetNoSenderLog exists so a HOSTED mailbox operator "cannot tell WHO sent each
// message" (mailbox.go:77-80, and the field comment at :60-66). The mechanism is
// sanitize(), which blanks Message.Sender before the message is persisted.
//
// That held when it was written (76d14f0, 2026-09-05). Message.SenderSigPub was
// added 80 days LATER (2f643aa, 2026-11-24) so a recipient could tell an
// authenticated speaker from a claimed one — a real improvement — and
// sanitize() was never taught about the new field. Measured at HEAD 91326eb,
// sanitize() has exactly one line under its guard:
//
//	if m.noSenderLog {
//	    msg.Sender = ""
//	}
//
// So a hosted mailbox with noSenderLog ON writes the sender's Ed25519 PUBLIC KEY
// to the durable log while blanking the string next to it. That is not a
// cosmetic asymmetry: SenderSigPub is a stable per-identity value, so the
// operator can (a) confirm the same person sent every message they hold, (b)
// link that identity across every mailbox on the service that talks to them, and
// (c) match it against any other surface where that key appears. The field the
// operator was promised they would not get is the field that does the linking.
//
// WORSE, THE ATTRIBUTION RENDERER MAKES IT VISIBLE. printMessage
// (cmd/spore/mailboxcmd.go:400-404) prints "signed by <SenderSigPub>" whenever
// the field is >= 16 chars. A recipient on a hosted mailbox therefore learns the
// signer from the operator's own log — which is the recipient-facing half of the
// fix working exactly as intended — but the operator keeps the same value, which
// is the half that never got sanitized.
//
// WHAT IS AND IS NOT CLAIMED
// --------------------------
// Blanking the signer under noSenderLog does NOT weaken sender authentication.
// Authentication is verified by the codec BEFORE the message reaches sanitize
// (secure.Codec.unwrapSender), refusal of unpinned senders is secure.Codec.Pin's
// decision and is untouched, and a local (non-hosted) mailbox keeps both fields
// — that direction is pinned as a control so this cannot be read as "the signer
// is now thrown away everywhere."
//
// The honest limit stays: this makes the hosted path stop RETAINING the signer,
// it does not make the hosted path metadata-private. Timing, volume and arrival
// order are still visible to the operator, which is exactly what P2-1 says the
// buyer must be told.
//
// Every guard here FAILS on the pre-fix tree (91326eb). The controls pass on
// BOTH trees, so a control cannot be mistaken for a guard and a red suite cannot
// be blamed on the harness.
package mailbox

import (
	"context"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/whisper"
)

// deliverTextTo runs one attributable text whisper through Deliver against m and
// returns the delivered message AND the hex signer that actually signed it.
// Returning the signer from the SAME call is deliberate: an earlier draft of
// this file minted the keypair separately from the delivery and compared two
// unrelated keys, which would have made the assertion vacuous.
// inc.Sender deliberately does NOT equal the signer, so the two facts stay
// distinguishable.
func deliverTextTo(t *testing.T, m *Mailbox, txid, body string) (Message, string) {
	t.Helper()
	send, recv, aliceSig := securePair(t, m)
	payload, err := send.EncodeText(body)
	if err != nil {
		t.Fatal(err)
	}
	inc := chain.Incoming{TxID: txid, Sender: "chain-says-alice",
		TopoHeight: 11, Payload: payload}
	msgs, err := m.Deliver(context.Background(), inc, recv,
		func(context.Context, [32]byte) ([]byte, error) {
			t.Fatal("a text whisper must not trigger a body fetch")
			return nil, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d messages, want 1", len(msgs))
	}
	return msgs[0], hex.EncodeToString(aliceSig)
}

// readLogWithMailboxKey opens the durable log the way the HOSTED OPERATOR can —
// using the mailbox key, which is what the operator holds — and returns every
// message they can read. This is the surface the noSenderLog promise is about,
// so it is the surface the guards assert on.
func readLogWithMailboxKey(t *testing.T, m *Mailbox) []Message {
	t.Helper()
	logPath := filepath.Join(m.Dir(), msgsFile)
	logKey, err := LogKey(m.Key())
	if err != nil {
		t.Fatal(err)
	}
	ml, err := OpenLog(logPath, logKey)
	if err != nil {
		t.Fatal(err)
	}
	all, err := ml.All()
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// ------------------------------------------------------------------- guards

// TestNoSenderLog_BlanksTheSignerOnDisk is the primary pin. A hosted mailbox
// with the promise ON must not persist the signer.
func TestNoSenderLog_BlanksTheSignerOnDisk(t *testing.T) {
	m := openMailbox(t)
	m.SetNoSenderLog(true)
	msg, wantSigner := deliverTextTo(t, m, "tx-hosted-1", "hosted hello")
	if wantSigner == "" {
		t.Fatal("harness produced an empty signer; the guard would be vacuous")
	}

	// The in-memory delivery is sanitized too — otherwise the caller who pushes
	// gets the fact back even though it never reached disk.
	if msg.SenderSigPub != "" {
		t.Fatalf("delivered.SenderSigPub = %q, want empty under noSenderLog",
			msg.SenderSigPub)
	}

	all := readLogWithMailboxKey(t, m)
	if len(all) != 1 {
		t.Fatalf("operator read %d messages, want 1", len(all))
	}
	if all[0].SenderSigPub != "" {
		t.Fatalf("the hosted operator's log still names the signer: %q "+
			"(want empty; the promise is that they cannot tell WHO sent it)",
			all[0].SenderSigPub)
	}
	if all[0].Sender != "" {
		t.Fatalf("the hosted operator's log still names the chain sender: %q",
			all[0].Sender)
	}
	// Sanity: the signer we were promised was suppressed is the one the harness
	// actually used, so this cannot pass by both sides being empty.
	if wantSigner == all[0].SenderSigPub {
		t.Fatalf("log carries the very signer that was meant to be blanked: %q",
			all[0].SenderSigPub)
	}
}

// TestNoSenderLog_BlanksTheSignerOnTheLongBodyPath pins the second write site
// (receiveLong, mailbox.go), so a fix at only one of the two cannot pass.
func TestNoSenderLog_BlanksTheSignerOnTheLongBodyPath(t *testing.T) {
	m := openMailbox(t)
	ptr, transport := senderToMailbox(t, m, "hosted long body")
	send, recv, aliceSig := securePair(t, m)
	if hex.EncodeToString(aliceSig) == "" {
		t.Fatal("harness produced an empty signer")
	}

	payload, err := send.EncodePointer(ptr.EphemeralPub, ptr.CID)
	if err != nil {
		t.Fatal(err)
	}
	m.SetNoSenderLog(true)

	inc := chain.Incoming{TxID: "tx-hosted-long", Sender: "chain-says-alice",
		TopoHeight: 12, Payload: payload}
	msgs, err := m.Deliver(context.Background(), inc, recv, transport.Fetch)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d long messages, want 1", len(msgs))
	}
	if msgs[0].SenderSigPub != "" {
		t.Fatalf("long-body delivery leaked the signer: %q", msgs[0].SenderSigPub)
	}

	all := readLogWithMailboxKey(t, m)
	if len(all) != 1 {
		t.Fatalf("operator read %d messages, want 1", len(all))
	}
	if all[0].SenderSigPub != "" {
		t.Fatalf("the hosted operator's log still names the long-body signer: %q",
			all[0].SenderSigPub)
	}
	// The BODY must still arrive — sanitizing metadata must not eat the mail.
	if all[0].Text != "hosted long body" {
		t.Fatalf("sanitizing the signer damaged the body: %q", all[0].Text)
	}
}

// NOTE ON A TEST THAT WAS REMOVED, recorded rather than quietly dropped.
//
// A third guard here read the RAW log bytes and asserted the signer's hex does
// not appear in them. It PASSED on the pre-fix tree, which makes it a
// non-guard, and it was vacuous twice over:
//   (1) STRUCTURALLY: the log is XChaCha20-Poly1305 sealed and base64-encoded
//       (log.go sealLine), so a plaintext hex key can never appear in those
//       bytes whatever the struct holds. The assertion could not fail.
//   (2) BY MY OWN BUG: it minted its keypair with a separate securePair() call
//       rather than using the signer that actually signed the delivered
//       message, so it compared two unrelated keys.
// The real surface is the log as the OPERATOR reads it — decrypted with the
// mailbox key they hold — and that is exactly what readLogWithMailboxKey
// asserts on in the two guards above. A grep over ciphertext adds nothing.

// ----------------------------------------------------------------- controls
// These hold on BOTH trees: they pin behaviour the fix must NOT disturb.

// TestControl_LocalMailboxKeepsBothFields is the direction that matters most.
// noSenderLog is OFF for a personal mailbox, and there the recipient needs BOTH
// the chain sender (routing) and the signer (proof). A fix that blanked the
// signer unconditionally would break attribution — the very thing 2f643aa added.
func TestControl_LocalMailboxKeepsBothFields(t *testing.T) {
	m := openMailbox(t) // noSenderLog defaults off
	msg, wantSigner := deliverTextTo(t, m, "tx-local-1", "local hello")
	if wantSigner == "" {
		t.Fatal("harness produced an empty signer; the control would be vacuous")
	}

	if msg.Sender != "chain-says-alice" {
		t.Fatalf("local mailbox dropped the chain sender: %q", msg.Sender)
	}
	if msg.SenderSigPub != wantSigner {
		t.Fatalf("local mailbox dropped the signer: got %q want %q",
			msg.SenderSigPub, wantSigner)
	}

	all := readLogWithMailboxKey(t, m)
	if len(all) != 1 {
		t.Fatalf("read %d messages, want 1", len(all))
	}
	if all[0].SenderSigPub != wantSigner {
		t.Fatalf("local mailbox lost the signer on disk: %q", all[0].SenderSigPub)
	}
}

// TestControl_AnUnsignedCodecStillStoresTheBody pins that sanitizing metadata
// never becomes a reason to drop mail: a codec that cannot attribute still
// delivers, with an empty signer, on BOTH configurations.
func TestControl_AnUnsignedCodecStillStoresTheBody(t *testing.T) {
	for _, hosted := range []bool{false, true} {
		m := openMailbox(t)
		m.SetNoSenderLog(hosted)
		inner := whisper.CanonicalCodec{}

		payload, err := inner.EncodeText("unsigned hello")
		if err != nil {
			t.Fatal(err)
		}
		inc := chain.Incoming{TxID: "tx-unsigned", Sender: "plain-sender",
			TopoHeight: 4, Payload: payload}
		msgs, err := m.Deliver(context.Background(), inc, inner, nil)
		if err != nil {
			t.Fatalf("hosted=%v: %v", hosted, err)
		}
		if len(msgs) != 1 {
			t.Fatalf("hosted=%v: unattributable is not refused", hosted)
		}
		if msgs[0].Text != "unsigned hello" {
			t.Fatalf("hosted=%v: body lost: %q", hosted, msgs[0].Text)
		}
		if msgs[0].SenderSigPub != "" {
			t.Fatalf("hosted=%v: an unsigned codec invented a signer: %q",
				hosted, msgs[0].SenderSigPub)
		}
	}
}
