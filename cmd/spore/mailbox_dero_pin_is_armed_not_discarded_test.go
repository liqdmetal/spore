package main

// THE MAILBOX'S DERO LANE THREW THE OPERATOR'S PIN AWAY *AND* REFUSED EVERY
// SIGNED DERO ENVELOPE. Both halves of the old warning were false.
//
// WHAT THE OLD BRANCH CLAIMED (mailboxcmd.go, `-chain dero`): "DERO encrypts the
// whisper payload to the wallet natively, so there is no envelope and therefore
// no sender SIGNATURE to pin against" -- emitted as a WARNING over a pin it then
// discarded by returning the bare whisper.DeroCodec{}.
//
// MEASURED 2026-12-10 through mailboxCodec(), the function both shipped daemons
// call, on a mailbox holding an armed pin for alice:
//
//	alice  (pinned)   signed envelope -> NOT DELIVERED, recorded cause_unreported
//	mallory (unpinned) signed envelope -> NOT DELIVERED, recorded cause_unreported
//	native DERO whisper                -> DELIVERED
//
// So the ONLY DERO mail this lane could ever accept was the native whisper that
// carries no signer at all -- exactly the one shape no pin can police. And
// `msg send -chain dero -key ... -peer-pub ...` mints SIGNED envelopes, so the
// documented DERO send path produced mail this inbox refused and counted under a
// cause that names nothing. An operator who pinned a contact, sent to them on this
// chain, and watched the message never arrive was told the pin was IGNORED, which
// is true of nothing they could observe and hides the fact that their mail was
// being thrown away.
//
// THE MECHANISM EXISTS AND IS CHAIN-AGNOSTIC. secure.Codec's pin check runs on the
// unwrapped envelope, after Open, so a pin enforces on DERO envelopes the moment
// this branch arms one. `msg recv -chain dero` already carries that fix; the
// mailbox -- the surface that keeps a durable inbox -- had not been measured.
//
// WHAT IS STILL TRUE, and why this is the LEGACY codec rather than the strict one:
// a DERO-native whisper is not an envelope at all, so no signer exists to check
// and a pin cannot cover it. NewRecvCodec would refuse that mail outright and
// brick the one path that works on this chain. The residual is ONE SHAPE of mail,
// named in a note line, not the whole chain.
//
// STRUCTURE. Every assertion drives mailboxCodec() and then measures the
// user-observable consequence through Mailbox.Deliver -- did this sender's mail
// reach the inbox, and if not, under what recorded cause. Nothing here names a
// symbol the fix adds, so the file COMPILES on the pre-fix tree and the arms fail
// there for the reason they exist rather than for a missing name.

import (
	"context"
	"flag"
	"log"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/mailbox"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/whisper"
)

// deroMailboxRig is one mailbox plus signed envelopes from two senders and one
// native DERO whisper, all addressed to that mailbox.
type deroMailboxRig struct {
	mb          *mailbox.Mailbox
	fromAlice   []byte // signed envelope, signer IS the pinned key
	fromMallory []byte // signed envelope, signer is NOT pinned
	native      []byte // DERO-native whisper: no envelope, so no signer to check
	alicePin    string // hex of alice's Ed25519 signing key
}

func newDeroMailboxRig(t *testing.T) deroMailboxRig {
	t.Helper()
	mb, err := mailbox.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("mailbox.Open: %v", err)
	}
	alice, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	mallory, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// Both senders use the DERO inner codec, which is what secureSendCodec does
	// for -chain dero, so any refusal below is about the PIN and the envelope
	// rather than an inner-codec mismatch.
	sendA, err := secure.NewSendCodec(whisper.DeroCodec{}, alice.Priv, mb.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	fromAlice, err := sendA.EncodeText("alice, the pinned contact")
	if err != nil {
		t.Fatal(err)
	}
	sendM, err := secure.NewSendCodec(whisper.DeroCodec{}, mallory.Priv, mb.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	fromMallory, err := sendM.EncodeText("mallory, never pinned")
	if err != nil {
		t.Fatal(err)
	}
	native, err := (whisper.DeroCodec{}).EncodeText("native dero whisper")
	if err != nil {
		t.Fatal(err)
	}
	aliceSig, err := secure.SigPubOf(alice.Priv)
	if err != nil {
		t.Fatal(err)
	}
	return deroMailboxRig{
		mb:          mb,
		fromAlice:   fromAlice,
		fromMallory: fromMallory,
		native:      native,
		alicePin:    hexOf(aliceSig),
	}
}

// codec builds the receive codec the SHIPPED `mailbox run -chain dero` builds,
// capturing what it logged so an arm can measure the announcement too.
func (r deroMailboxRig) codec(t *testing.T, pin string) (whisper.Codec, string) {
	t.Helper()
	fs := flag.NewFlagSet("mailbox run", flag.ContinueOnError)
	fs.String("chain", "dero", "chain backend")
	fs.String("pin", "", "pin a sender's Ed25519 signing key")
	if pin != "" {
		if err := fs.Set("pin", pin); err != nil {
			t.Fatalf("set pin: %v", err)
		}
	}
	var buf strings.Builder
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	c := mailboxCodec(fs, r.mb, "mailbox")
	log.SetOutput(prev)
	return c, buf.String()
}

// delivers runs one payload through Mailbox.Deliver -- the path a poller's scan
// uses -- and reports how many messages landed and the causes recorded.
func (r deroMailboxRig) delivers(t *testing.T, c whisper.Codec, txid string, payload []byte) (int, map[whisper.RefusalCause]int) {
	t.Helper()
	msgs, err := r.mb.Deliver(context.Background(),
		chain.Incoming{TxID: txid, Payload: payload}, c, nil)
	if err != nil {
		t.Fatalf("Deliver(%s): %v", txid, err)
	}
	return len(msgs), r.mb.RefusalCounts()
}

// ------------------------------------------------------------------ guards --

// TestDeroMailboxDeliversThePinnedContactsSignedEnvelope is the first guard. On
// the pre-fix tree the branch returned the bare DeroCodec, which cannot open an
// envelope at all, so the pinned contact's own mail never arrived -- while the
// warning blamed the pin.
func TestDeroMailboxDeliversThePinnedContactsSignedEnvelope(t *testing.T) {
	r := newDeroMailboxRig(t)
	c, _ := r.codec(t, r.alicePin)
	n, _ := r.delivers(t, c, "tx-alice", r.fromAlice)
	if n != 1 {
		t.Fatalf("`mailbox run -chain dero -pin <alice>` delivered %d message(s) "+
			"from alice, who IS the pinned contact: the branch returned the bare "+
			"DERO codec, which cannot open a signed envelope, so DERO's documented "+
			"send path (%s) produced mail this inbox silently discarded while the "+
			"warning claimed the pin was the unenforceable half", n,
			"secureSendCodec builds one whenever -key and -peer-pub are given")
	}
}

// TestDeroMailboxRefusesAnUnpinnedSignerByCause is the second guard, and it is
// the one that makes the first non-vacuous: a "fix" that delivered everything
// would pass the arm above. The refusal must also be RECORDED UNDER THE RIGHT
// CAUSE. Pre-fix, mallory was refused too -- but as cause_unreported, because the
// bare DeroCodec cannot explain itself -- so the operator could not tell
// "enforcement is working" from "nothing here decodes".
func TestDeroMailboxRefusesAnUnpinnedSignerByCause(t *testing.T) {
	r := newDeroMailboxRig(t)
	c, _ := r.codec(t, r.alicePin)
	n, counts := r.delivers(t, c, "tx-mallory", r.fromMallory)
	if n != 0 {
		t.Fatalf("an armed pin delivered %d message(s) signed by an UNPINNED "+
			"sender: attribution is being displayed as authentication", n)
	}
	if counts[whisper.RefusalUnpinned] != 1 {
		t.Fatalf("an unpinned signer's envelope was refused with counts %v, want "+
			"%s=1: the envelope opened and the PIN refused it, which is enforcement "+
			"working and has a different remedy from a payload that never decoded",
			counts, whisper.RefusalUnpinned)
	}
}

// TestDeroMailboxDoesNotClaimThePinIsIgnored bounds the announcement. The old
// line told an operator their allowlist could not be enforced on this chain,
// which understated coverage as badly as an overclaim would.
func TestDeroMailboxDoesNotClaimThePinIsIgnored(t *testing.T) {
	r := newDeroMailboxRig(t)
	_, logged := r.codec(t, r.alicePin)
	lower := strings.ToLower(logged)
	if strings.Contains(lower, "ignored") {
		t.Fatalf("an armed DERO mailbox still reports the pin as IGNORED, which is "+
			"the discarded-pin defect rather than a caveat; log=%q", logged)
	}
	if !strings.Contains(lower, "armed") {
		t.Fatalf("an armed DERO mailbox is not announced as ARMED, so the operator "+
			"cannot tell enforcement is on; log=%q", logged)
	}
	// The residual must still be named, and named as a SHAPE of mail rather than
	// as the chain -- otherwise the fix trades an underclaim for an overclaim.
	if !strings.Contains(lower, "native") || !strings.Contains(lower, "envelope") {
		t.Fatalf("the DERO announcement no longer states what a pin CANNOT cover "+
			"(non-envelope native whispers carry no signer), so an armed operator "+
			"reads ARMED as \"everything is policed\"; log=%q", logged)
	}
}

// ---------------------------------------------------------------- controls --
// These hold on BOTH trees. They bound the guards: a "fix" that switched to the
// strict codec or that invented enforcement where none can exist fails here.

// TestControlDeroMailboxStillDeliversNativeWhispers is the load-bearing control.
// A DERO-native whisper carries no envelope and therefore no signer, so no pin can
// act on it. Switching the branch to NewRecvCodec would deliver alice and refuse
// mallory while bricking exactly the mail this chain is good at.
func TestControlDeroMailboxStillDeliversNativeWhispers(t *testing.T) {
	r := newDeroMailboxRig(t)
	for _, pin := range []string{"", r.alicePin} {
		mb, err := mailbox.Open(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := deroMailboxRig{mb: mb}.codecFor(t, pin, true)
		n, _ := deroMailboxRig{mb: mb}.delivers(t, c, "tx-native", r.native)
		if n != 1 {
			t.Fatalf("pin=%-5v: a DERO-native whisper was NOT delivered (%d "+
				"message(s)): no signer exists to pin against, so a pin must neither "+
				"cover it nor break it -- refusing it would lock the user out of the "+
				"one path that already works on this chain", pin != "", n)
		}
	}
}

// codecFor builds the shipped DERO codec against an arbitrary mailbox, so the
// control can use a fresh inbox per pin state.
func (r deroMailboxRig) codecFor(t *testing.T, pin string, allowNative ...bool) (whisper.Codec, string) {
	t.Helper()
	fs := flag.NewFlagSet("mailbox run", flag.ContinueOnError)
	fs.String("chain", "dero", "chain backend")
	fs.String("pin", "", "pin a sender's Ed25519 signing key")
	fs.Bool("allow-unauthenticated-dero", false, "explicitly accept unsigned DERO whispers")
	if len(allowNative) > 0 && allowNative[0] {
		_ = fs.Set("allow-unauthenticated-dero", "true")
	}
	if pin != "" {
		if err := fs.Set("pin", pin); err != nil {
			t.Fatalf("set pin: %v", err)
		}
	}
	var buf strings.Builder
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	c := mailboxCodec(fs, r.mb, "mailbox")
	log.SetOutput(prev)
	return c, buf.String()
}

func TestUnpinnedDeroMailboxRefusesBothSignedSenders(t *testing.T) {
	r := newDeroMailboxRig(t)
	c, _ := r.codec(t, "")
	if n, _ := r.delivers(t, c, "tx-alice", r.fromAlice); n != 0 {
		t.Fatal("mailbox delivered signed mail without a pinned contact")
	}
	if n, _ := r.delivers(t, c, "tx-mallory", r.fromMallory); n != 0 {
		t.Fatal("mailbox delivered unknown signed sender without a pinned contact")
	}
}

func TestDeroMailboxNativeRequiresExplicitOptIn(t *testing.T) {
	r := newDeroMailboxRig(t)
	c, _ := r.codec(t, r.alicePin)
	if n, _ := r.delivers(t, c, "tx-native-default", r.native); n != 0 {
		t.Fatal("mailbox delivered native unsigned DERO mail without explicit opt-in")
	}
	c, _ = r.codecFor(t, r.alicePin, true)
	if n, _ := r.delivers(t, c, "tx-native-optin", r.native); n != 1 {
		t.Fatal("explicit native DERO opt-in did not deliver native mail")
	}
}
