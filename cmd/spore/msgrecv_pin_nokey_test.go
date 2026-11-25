package main

// `msg recv -pin` WITHOUT `-key` IS A SILENT NO-OP ON EVERY CHAIN.
//
// Sender pinning is enforced inside secure.Codec.unwrapSender, which this
// branch never reaches: with an empty -key, secureRecvCodec returns the bare
// inner codec, so the arm list cannot exist. The pin is not rejected — nothing
// reads it — and on DERO not one line is logged, so an operator who pasted a
// contact's sig key and forgot the -key believes sender authentication is armed
// on a receiver that cannot even see a signature.
//
// The DERO WITH-KEY branch already warns for exactly this shape ("-pin value(s)
// IGNORED on chain dero"), which is what makes the silence one branch earlier an
// inconsistency rather than a deliberate choice.
//
// MEASURED before the fix, one call per chain through secureRecvCodec with -pin
// set and -key empty:
//   evm     -> whisper.CanonicalCodec, log names the missing key, says nothing about the pin
//   xmr     -> whisper.CanonicalCodec, same
//   solana  -> whisper.CanonicalCodec, same
//   dero    -> whisper.DeroCodec,      log is EMPTY
//
// STRUCTURE. Every case drives secureRecvCodec — the function the shipped
// binary calls — and reads only the LOG, so nothing here names a symbol the fix
// adds and every case compiles on the pre-fix tree. The guard fails there by
// BEHAVIOUR (a pin that was ignored and never mentioned), not by a missing
// name.

import (
	"bytes"
	"flag"
	"log"
	"strings"
	"testing"
)

// recvCodecLog builds the shipped `msg recv` codec for a chain and returns what
// it logged while doing so.
func recvCodecLog(t *testing.T, chainType, key, pin string) string {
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

// pinValue is a syntactically valid 32-byte Ed25519 public key in hex. It is a
// constant so the guards turn on the WIRING, not on key validation.
const pinValue = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"

// TestPinWithoutKeyNamesItselfIgnored is the guard: every chain must say that a
// pin it cannot enforce was ignored.
func TestPinWithoutKeyNamesItselfIgnored(t *testing.T) {
	cases := []struct{ chain string }{
		{"evm"}, {"xmr"}, {"solana"}, {"dero"},
	}
	for _, c := range cases {
		out := recvCodecLog(t, c.chain, "", pinValue)
		if !strings.Contains(strings.ToLower(out), "pin") {
			t.Errorf("chain %s: -pin was accepted and enforced by NOTHING on a "+
				"receiver built with no -key, and the log never mentions the pin, "+
				"so the operator cannot tell their pin did nothing. log=%q",
				c.chain, out)
		}
	}
}

// TestPinWithoutKeyControls holds on BOTH trees: these measure behaviour the fix
// must not change.
func TestPinWithoutKeyControls(t *testing.T) {
	// CONTROL 1: an armed pin (with a key) is announced. This is armPins' own
	// line and it must survive the change.
	key := strings.Repeat("11", 32)
	for _, chain := range []string{"evm", "xmr", "solana"} {
		out := recvCodecLog(t, chain, key, pinValue)
		if !strings.Contains(strings.ToLower(out), "pin") {
			t.Errorf("chain %s: an ARMED pin is not announced; log=%q", chain, out)
		}
	}
	// CONTROL 2: no pin, no key — the missing-key warning still fires on a
	// public chain, so a guard that merely looks for "any log line" is caught.
	out := recvCodecLog(t, "evm", "", "")
	if !strings.Contains(out, "no -key") {
		t.Errorf("the no-key warning disappeared; log=%q", out)
	}
	// CONTROL 3 IS DELIBERATELY ABSENT. armPins calls check() on a malformed pin,
	// and check() is log.Fatal — so a test that drives a bad pin through
	// secureRecvCodec terminates the whole test BINARY rather than failing one
	// arm. That is a broken control, not a strict one: it would report the
	// package as failed with no message naming the arm. A guard whose refusal
	// path cannot be observed in-process is measured at the library instead
	// (secure.Codec.Pin returns ErrBadPin; see pin_canonical_test.go).
}
