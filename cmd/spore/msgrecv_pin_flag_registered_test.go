package main

// `spore msg recv -pin <key>` — the documented receive path — REJECTED the flag.
//
// THE GAP, measured on the shipped binary rather than inferred:
//
//	secureRecvCodec arms sender pinning from fs.Lookup("pin")
//	msgRecv's flagset registers 12 flags and NOT ONE of them is -pin
//
// So `pinsFromFlags(fs)` read a nil flag on every run and returned nil, and
// armPins armed nothing. The code that arms the accept list was correct
// (3f9d2a1 covered mailbox run/host, and the arming call is there in
// secureRecvCodec) and it was UNREACHABLE from the CLI: the operator's
// documented command was refused by the flag parser before the codec was ever
// built. Measured with the real registrations:
//
//	fs.Set("pin", "ababab")  ->  err=no such flag -pin
//	fs.Lookup("pin")         ->  <nil>
//
// With flag.ExitOnError that is a hard exit before any mailbox exists, so the
// user following docs/SENDER_AUTH.md on `msg recv` could not pin a contact at
// all -- and would conclude pinning was unsupported rather than broken.
//
// WHY THE EXISTING TEST COULD NOT SEE IT. cmd/spore/msgrecv_pin_test.go builds
// its OWN FlagSet and registers -pin on it before calling secureRecvCodec. That
// proves the arming code works when a flag exists; it cannot notice that the
// SHIPPED parser never creates one. A test that supplies the very thing under
// test is the fixture-agrees-with-the-verifier shape: it passes on a tree where
// the product is unusable.
//
// STRUCTURE. This drives msgRecv ITSELF with real argv, in a child process,
// because msgRecv uses flag.ExitOnError and calls os.Exit(2) on an unknown
// flag -- the defect's own user-visible consequence. Nothing here names a
// symbol the fix adds, so every arm COMPILES on the pre-fix tree and fails
// there by BEHAVIOUR.
//
// THE CONTROL IS THE POINT. A guard asserting "no undefined-flag message"
// passes on any tree if the child never ran, printed nothing, or crashed for
// an unrelated reason. So the control drives an ACTUALLY undefined flag and
// requires the identical detector to fire. Without that arm the guard is
// vacuous -- it would go green because the instrument was broken, not because
// the flag existed.

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const (
	pinFlagChildEnv = "SPORE_MSGRECV_PINFLAG_CHILD"
	// The exact wording the Go flag package emits for an unknown flag. Both the
	// guard and the control match on this same string, which is what makes the
	// control able to certify the detector.
	undefinedFlagMsg = "flag provided but not defined"
)

// runMsgRecvChild re-executes this test binary and calls the SHIPPED msgRecv
// with argv, so the real flagset construction is exercised.
//
// msgRecv never returns on success (it polls the chain forever) and calls
// os.Exit on a bad flag, so the child is always killed by a deadline. What is
// measured is what it printed, never its exit status: a timeout kill and a
// log.Fatal from a missing chain backend are both "got past the flag parser",
// which is the only distinction that matters here.
func runMsgRecvChild(t *testing.T, argv []string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, os.Args[0],
		"-test.run=TestMsgRecvChildHelper$", "-test.v=false")
	cmd.Env = append(os.Environ(),
		pinFlagChildEnv+"=1",
		"SPORE_MSGRECV_ARGV="+strings.Join(argv, "\x1f"))
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// TestMsgRecvChildHelper is not a test: it is the child body, and it only acts
// when the environment marks it.
func TestMsgRecvChildHelper(t *testing.T) {
	if os.Getenv(pinFlagChildEnv) != "1" {
		return
	}
	raw := os.Getenv("SPORE_MSGRECV_ARGV")
	var argv []string
	if raw != "" {
		argv = strings.Split(raw, "\x1f")
	}
	// The shipped entry point, exactly as main dispatches it.
	msgRecv(argv)
	os.Exit(0) // reached only if msgRecv returned, which it does on a closed
	// channel or a cancelled context; either way the flag parser accepted argv.
}

// ------------------------------------------------------------------ guard --

func TestMsgRecvAcceptsTheDocumentedPinFlag(t *testing.T) {
	if os.Getenv(pinFlagChildEnv) == "1" {
		return // the child body is the helper above
	}
	// A syntactically valid 32-byte Ed25519 key, so a rejection can only be the
	// flag parser and never the key validation.
	pin := strings.Repeat("ab", 32)
	out := runMsgRecvChild(t, []string{"-chain", "evm", "-pin", pin})

	if strings.Contains(out, undefinedFlagMsg) {
		t.Fatalf("`spore msg recv -pin <key>` was refused by the flag parser: "+
			"the documented receive path cannot arm sender authentication, so a user who "+
			"pinned a contact still accepts mail signed by anyone\n--- child output ---\n%s", out)
	}
}

// ---------------------------------------------------------------- controls --

func TestControlTheDetectorSeesAnActuallyUndefinedFlag(t *testing.T) {
	// THE arm that makes the guard above non-vacuous. If -pin really were
	// registered, this must still catch an undefined neighbour -- otherwise the
	// guard could be passing because the child never started, printed nothing,
	// or died before parsing. Asserts the instrument works, on BOTH trees.
	if os.Getenv(pinFlagChildEnv) == "1" {
		return
	}
	out := runMsgRecvChild(t, []string{"-chain", "evm", "-nosuchflag", "x"})
	if !strings.Contains(out, undefinedFlagMsg) {
		t.Fatalf("the child never reported an undefined flag, so the -pin guard "+
			"above cannot distinguish an accepted flag from a broken harness\n--- child output ---\n%s", out)
	}
	if !strings.Contains(out, "-nosuchflag") {
		t.Fatalf("the detector fired but did not name the flag:\n%s", out)
	}
}

func TestControlTheChildRunsAtAll(t *testing.T) {
	// Second control: proves the child reaches msgRecv. `-chain` with no backend
	// configured must produce SOME output from the shipped path (a backend
	// error, a listen log line) -- silence would mean the harness is broken and
	// the guard above is measuring nothing.
	if os.Getenv(pinFlagChildEnv) == "1" {
		return
	}
	out := runMsgRecvChild(t, []string{"-chain", "evm"})
	if strings.TrimSpace(out) == "" {
		t.Fatal("the child produced no output at all: the -pin guard would pass vacuously")
	}
}
