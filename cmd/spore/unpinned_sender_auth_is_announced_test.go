package main

// THE UNPINNED DEFAULT WAS THE ONLY STATE THAT SAID NOTHING.
//
// ROADMAP-PRODUCTION.md bar 5: "An ordinary user cannot configure it into an
// unsafe state by default." Sender authentication has exactly two states once
// the receive codec exists:
//
//   armed    - pins exist, unwrapSender refuses any other signer, and armPins
//              logs "sender pinning ARMED".
//   unarmed  - no pins, every validly-signed envelope decodes and its signer is
//              only ATTRIBUTED, and before this fix armPins logged NOTHING.
//
// So the unarmed state was silent, and it is the DEFAULT. An operator who never
// passed -pin and never wrote pins.json saw a quiet, healthy-looking receiver
// while the product enforced no allowlist at all. The operator who DID pin got
// a line saying so; the operator who did not got silence, which reads as "there
// was nothing to report" rather than "authenticity is attribution only here".
//
// MEASURED 2026-12-07 through secureRecvCodec -- the function the shipped
// binary calls -- with a real -key and NO -pin:
//
//   evm     -> log is the EMPTY STRING, "pinning" absent
//   xmr     -> log is the EMPTY STRING, "pinning" absent
//   solana  -> log is the EMPTY STRING, "pinning" absent
//
// STRUCTURE. Every arm drives secureRecvCodec and reads only the LOG, so
// nothing here names a symbol the fix adds and every arm compiles on the
// pre-fix tree. The guard fails there by BEHAVIOUR (a public-chain receiver
// that never mentions pinning), not by a missing name. The counter-arms hold on
// both trees: they measure what the fix must not change.

import (
	"bytes"
	"flag"
	"log"
	"strings"
	"testing"
)

// recvLog drives the shipped `msg recv` codec builder and returns what it
// logged while doing so. key and pin are set only when non-empty so an arm can
// express "flag absent" rather than "flag set to empty".
func recvLog(t *testing.T, chainType, key, pin string) string {
	t.Helper()
	fs := flag.NewFlagSet("msg recv", flag.ContinueOnError)
	fs.String("chain", chainType, "chain backend")
	fs.String("key", "", "our spore priv key (64 hex)")
	fs.String("pin", "", "pin a sender's Ed25519 signing key")
	if key != "" {
		if err := fs.Set("key", key); err != nil {
			t.Fatalf("set key: %v", err)
		}
	}
	if pin != "" {
		if err := fs.Set("pin", pin); err != nil {
			t.Fatalf("set pin: %v", err)
		}
	}
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	_ = secureRecvCodec(fs, chainType)
	return buf.String()
}

// TestTheUnpinnedDefaultNamesItself is the guard. It FAILS on the pre-fix tree,
// where a keyed receiver with no pins logs the empty string.
func TestTheUnpinnedDefaultNamesItself(t *testing.T) {
	key := strings.Repeat("11", 32)
	for _, chain := range []string{"evm", "xmr", "solana"} {
		out := recvLog(t, chain, key, "")
		lower := strings.ToLower(out)
		if !strings.Contains(lower, "pinning") {
			t.Errorf("chain %s: a receiver running the DEFAULT (no -pin, no pins.json) "+
				"never mentions pinning, so the operator cannot tell that sender "+
				"authentication is attribution-only here. log=%q", chain, out)
			continue
		}
		// Naming it is not enough: it must say which way it went. A line that
		// only says "pinning" would pass a weaker guard while telling the
		// operator nothing, which is the defect wearing a log statement.
		if !strings.Contains(lower, "not armed") {
			t.Errorf("chain %s: the log mentions pinning but does not say it is NOT "+
				"armed, so the two states are not distinguishable. log=%q", chain, out)
		}
	}
}

// TestSenderPinningAnnouncementControls holds on BOTH trees: these measure
// behaviour this fix must not change.
func TestSenderPinningAnnouncementControls(t *testing.T) {
	key := strings.Repeat("11", 32)
	pin := strings.Repeat("22", 32)

	// CONTROL 1: an ARMED pin is still announced as ARMED, and is not mistaken
	// for the unarmed line.
	for _, chain := range []string{"evm", "xmr", "solana"} {
		out := recvLog(t, chain, key, pin)
		lower := strings.ToLower(out)
		if !strings.Contains(lower, "armed") {
			t.Errorf("chain %s: an ARMED pin is no longer announced; log=%q", chain, out)
		}
		if strings.Contains(lower, "not armed") {
			t.Errorf("chain %s: an ARMED pin reports itself as NOT armed, so the "+
				"two states are inverted rather than distinguished; log=%q", chain, out)
		}
	}

	// CONTROL 2 USED TO ASSERT THE OPPOSITE, AND ITS PREMISE WAS FALSE.
	//
	// It required that -chain dero say NOTHING about pinning, on the reasoning
	// that "DERO whisper payloads carry no envelope signer -- secureRecvCodec
	// returns DeroCodec before armPins is reached". MEASURED 2026-12-09: the
	// second clause is wrong and the conclusion it supported was expensive. A
	// secure.Codec still wraps DeroCodec on this branch (NewRecvCodecLegacy),
	// and its pin check is chain-agnostic -- so with a key, a pin, and a SIGNED
	// DERO envelope from an unpinned sender, the codec answered
	// cause=sender_not_pinned and refused. `msg send -chain dero -key ...
	// -peer-pub ...` mints exactly such envelopes, so the mail existed.
	//
	// The old branch therefore discarded a pin that WOULD have enforced and
	// said policing was impossible. What is true is narrower: a DERO-NATIVE
	// whisper is not an envelope, carries no signer, and a pin cannot cover it.
	// So dero must announce its state like every other chain (the unarmed
	// default must never be silent), and it must be the dero-specific sentence
	// that names which mail the pin cannot reach.
	out := recvLog(t, "dero", key, "")
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "pinning") {
		t.Errorf("chain dero: a receiver with a key and no pin said nothing about "+
			"sender authentication, so the documented unpinned default is silent on a "+
			"chain where a pin DOES enforce on envelopes; log=%q", out)
	}
	if !strings.Contains(lower, "native") && !strings.Contains(lower, "non-envelope") {
		t.Errorf("chain dero: the announcement does not name the one state a pin "+
			"cannot cover, so an operator reading it would think either everything or "+
			"nothing is covered; log=%q", out)
	}
	// CONTROL 2b: and an ARMED dero pin is announced as armed, not as ignored.
	armed := recvLog(t, "dero", key, pin)
	if !strings.Contains(strings.ToLower(armed), "armed") {
		t.Errorf("chain dero: an armed pin is not announced; log=%q", armed)
	}
	if strings.Contains(strings.ToLower(armed), "ignored") {
		t.Errorf("chain dero: an armed pin still reports itself IGNORED, which is "+
			"the discarded-pin defect; log=%q", armed)
	}

	// CONTROL 3: no key, no pin -- the missing-key warning still fires, so a
	// guard that merely looks for "any log line" is caught.
	if out := recvLog(t, "evm", "", ""); !strings.Contains(out, "no -key") {
		t.Errorf("the no-key warning disappeared; log=%q", out)
	}
}
