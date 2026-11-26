package safehttp

// One listen address, one -tokens file, two policies.
//
// MEASURED 2026-12-03 at acab108 (read, not run -- see "how the pre-fix
// behaviour is pinned" below): cmd/spore/mailboxhost.go decided whether a
// user's entry in -tokens counted as a CREDENTIAL with the inline test
//
//	tok := tokens[n]
//	if tok == "" && !safehttp.HostIsLoopback(*listen) { log.Fatalf(...) }
//	...
//	if tok != "" { handler = mb.HandlerToken(tok) } else { handler = mb.Handler() }
//
// Every other surface in this tree routes the same question through this
// package, where the rule is "non-empty after TrimSpace": CheckBind refuses a
// non-loopback bind whose token is blank after trimming, and RequireBearer
// PANICS on the same condition rather than reading an empty secret as "no
// auth". mailboxhost.go re-implemented it as `tok == ""` and got a third
// behaviour:
//
//	-tokens {"alice": "   "}   pre-fix: PRESENT -> gated, bearer gate demands
//	                                      exactly three spaces
//	                           shared policy: ABSENT -> the bind is refused
//
// Both readings are wrong and they are wrong in opposite directions. Read as
// present, the operator has shipped a secret of three spaces and believes the
// mailbox is locked. Read as absent, an operator who DID try to lock it gets
// an open mailbox and no warning. And this is not a peripheral surface: mailbox
// host is the only multi-user hosted listener in the tree -- the one the
// MODEL_B_SERVICE trust model is written about -- and it is the only listener
// whose gate is per-user rather than per-process.
//
// The verdict now REFUSES a blank-after-trimming entry instead of coercing it,
// because there is no correct coercion: a blank secret is a configuration
// error and is reported as one.
//
// HOW THE PRE-FIX BEHAVIOUR IS PINNED, AND WHY NOT BY RUNNING IT
// --------------------------------------------------------------
// The obvious control -- start the pre-fix binary with a blank token and watch
// it accept the bind -- means writing a file that can hold credentials, which
// Auto-review correctly held. So the control here reads the PRE-FIX SOURCE at a
// pinned sha and asserts the defect's shape is present in it: the inline test,
// the two-way handler choice, and no call to any shared helper. That proves the
// instrument can see the defect in code rather than merely asserting the fix.
// It is scoped honestly: it proves what acab108's source SAID, not what a
// binary of it did.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	preFixSha            = "acab108"
	mailboxHostPath      = "cmd/spore/mailboxhost.go"
	repoRootFromSafehttp = "../.."
)

// ---------------------------------------------------------------- the guards

func TestBlankTokenIsRefusedRatherThanReadAsACredential(t *testing.T) {
	// THE GUARD. Pre-fix this returned (gated=true, nil) for "   ".
	gated, err := HostTokenDecision("   ", "0.0.0.0:19292")
	if err == nil {
		t.Fatalf("a whitespace-only token was accepted as a credential "+
			"(gated=%v, err=nil); pre-fix it gated the surface behind a secret "+
			"of three spaces", gated)
	}
	if gated {
		t.Errorf("a refused token must not also report the surface as gated")
	}
	if !strings.Contains(err.Error(), "blank") {
		t.Errorf("the refusal should say the secret is blank, got: %v", err)
	}
}

func TestBlankTokenIsRefusedEvenOnLoopback(t *testing.T) {
	// A blank entry is a configuration error wherever it appears; on loopback
	// the old code silently demoted it to "no auth" with no message at all.
	if _, err := HostTokenDecision("\t\n ", "127.0.0.1:19292"); err == nil {
		t.Fatalf("a blank token on loopback was accepted silently")
	}
}

func TestAbsentTokenOnANonLoopbackBindIsRefused(t *testing.T) {
	// This behaviour is shared with the pre-fix code and must not regress.
	if _, err := HostTokenDecision("", "0.0.0.0:19292"); err == nil {
		t.Fatalf("an unauthenticated mailbox was allowed on a non-loopback bind")
	}
}

func TestAbsentTokenOnLoopbackOpensTheMailbox(t *testing.T) {
	// The documented, legitimate "no token, loopback only" case.
	gated, err := HostTokenDecision("", "127.0.0.1:19292")
	if err != nil || gated {
		t.Fatalf("loopback with no token should be open: gated=%v err=%v",
			gated, err)
	}
}

func TestARealTokenGatesEvenOnLoopback(t *testing.T) {
	// Loopback is a bind policy, not a reason to drop a configured secret.
	gated, err := HostTokenDecision("s3cret", "127.0.0.1:19292")
	if err != nil || !gated {
		t.Fatalf("a real token should gate: gated=%v err=%v", gated, err)
	}
}

func TestAPaddedRealTokenIsStillACredential(t *testing.T) {
	// Trimming decides USABILITY; it must not rewrite the secret the operator
	// supplied, because the bearer gate compares the raw value.
	gated, err := HostTokenDecision("  s3cret  ", "0.0.0.0:19292")
	if err != nil || !gated {
		t.Fatalf("a real token with padding is usable: gated=%v err=%v",
			gated, err)
	}
}

// --------------------------------------------------------------- the controls

func TestControlHostIsLoopbackStillSeparatesTheCases(t *testing.T) {
	// CONTROL, green on both trees: the bind classification both policies share.
	cases := map[string]bool{
		"127.0.0.1:19292": true,
		"localhost:19292": true,
		"[::1]:19292":     true,
		"0.0.0.0:19292":   false,
		":19292":          false,
		"192.168.1.5:1":   false,
	}
	for addr, want := range cases {
		if got := HostIsLoopback(addr); got != want {
			t.Errorf("HostIsLoopback(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestControlCheckBindStillRefusesABlankToken(t *testing.T) {
	// CONTROL, green on both trees: the shared rule this fix made mailbox host
	// agree with. If this ever fails the drift is back on every surface.
	if err := CheckBind("0.0.0.0:19292", "   ", "control"); err == nil {
		t.Fatalf("CheckBind accepted a blank token; the shared rule itself moved")
	}
}

// ------------------------------------------------ negative control: pre-fix code

func preFixSource(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repoRootFromSafehttp, "show",
		preFixSha+":"+mailboxHostPath).Output()
	if err != nil {
		t.Fatalf("the pre-fix source could not be read, so this control did "+
			"not run -- a control that does not run is not a pass: %v", err)
	}
	return string(out)
}

func TestGuardPredicateIsAbsentFromPreFixSource(t *testing.T) {
	// THE GUARD'S NON-VACUITY. Pre-fix there is no shared helper call at all,
	// so the guard above is demonstrably run against code holding the defect.
	src := preFixSource(t)
	if strings.Contains(src, "HostTokenDecision") {
		t.Fatalf("the pre-fix source already mentions HostTokenDecision; the " +
			"pin is on the wrong sha and every guard above would be vacuous")
	}
	if !strings.Contains(src, "tok == \"\"") {
		t.Fatalf("the inline `tok == \"\"` test is not in the pre-fix source; " +
			"the defect this fix reports is not the one that was there")
	}
}

func TestPreFixChoseItsHandlerByTheSameUntrimmedTest(t *testing.T) {
	// The consequence, in the pre-fix source: the handler choice and the
	// refusal shared one untrimmed comparison, which is how a blank secret
	// became both "present" and "a credential".
	src := preFixSource(t)
	if !strings.Contains(src, "if tok != \"\" {") {
		t.Fatalf("the pre-fix handler choice does not use the untrimmed test; "+
			"the two symptoms this fix reports may not have had one cause. "+
			"Source under %s", preFixSha)
	}
}

func TestCurrentSourceRoutesTheDecisionThroughThisPackage(t *testing.T) {
	// The other end of the pin: the shipping file today must call the shared
	// helper, or this whole fix is a function nobody consults -- the exact
	// defect shape ("a halt flag nothing reads") this lane keeps finding.
	src, err := os.ReadFile(filepath.Join(repoRootFromSafehttp, mailboxHostPath))
	if err != nil {
		t.Fatalf("current mailboxhost.go unreadable: %v", err)
	}
	if !strings.Contains(string(src), "safehttp.HostTokenDecision") {
		t.Fatalf("current mailboxhost.go does not call safehttp.HostTokenDecision")
	}
	if !strings.Contains(string(src), "if gated {") {
		t.Fatalf("current mailboxhost.go does not branch on the shared verdict")
	}
	// Assert the CONSTRUCT that was removed, not every use of the variable.
	// OWN ERROR, caught by this guard on its first run: the first draft banned
	// `if tok != "" {` anywhere in the file, and the per-user QR / profile PUT
	// gates legitimately keep it -- they are correct now precisely because a
	// blank token is refused at startup, so `tok` there is either "" or a real
	// secret. An over-broad guard fails on working code and gets weakened, so it
	// names the pair that WAS the defect: the token test and the handler choice
	// in one statement.
	if strings.Contains(string(src), "if tok != \"\" {\n\t\t\thandler = mb.HandlerToken(tok)") {
		t.Fatalf("current mailboxhost.go still chooses its handler by the " +
			"untrimmed test alongside the shared helper; the drift survived")
	}
}
