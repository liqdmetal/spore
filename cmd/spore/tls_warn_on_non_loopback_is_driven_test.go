// BAR 5'S TLS HALF WAS NAMED IN THE ROADMAP AND DRIVEN BY NOTHING.
//
// Last commit corrected bar 5's false claim about the TOKEN gate (eight of eight
// bind guards refuse) and named the open half as TLS: two sites WARN rather than
// refuse when -cert is unset on a non-loopback bind. That left the warn as an
// assertion in prose. MEASURED 2026-12-08 at 7f7116c: no test in the tree drives
// either warn. A guard the documentation promises and no test exercises can be
// deleted with the suite green -- which is exactly what bar 5's previous sentence
// did, in the other direction.
//
// MEASURED BY HAND before writing this file, on a binary built from 7f7116c:
//
//   mailbox run -listen 0.0.0.0:21999 -token probe      -> WARN on stderr, then
//                                                          exits 1 (-rpc missing)
//   mailbox run -listen 127.0.0.1:21997 -token probe    -> 0 warn lines
//   mailbox host -listen 0.0.0.0:21998                   -> WARN on stderr, then
//                                                          refuses at per-user token
//
// SO THE WARN IS REAL AND IT IS SILENT ON LOOPBACK. Both halves are pinned here,
// because "it warns" without "it stays quiet on loopback" would pass on a site
// that printed the warning unconditionally -- warning noise is not a security
// control.
//
// WHAT THE WARN IS AND IS NOT. It is a WARNING, not a refusal: the process
// continues and then refuses for a DIFFERENT reason (missing -rpc, missing
// per-user token). Bar 5 stays unticked for that reason. This file pins the warn
// that exists; it does not upgrade it into a gate, and it does not claim the
// exposure is closed.
//
// THE NEGATIVE CONTROL IS SOURCE-LEVEL AND SAYS SO. mailboxcmd.go's warn was
// added in 79fb246, so its parent blob 8e42819b has no warn text -- that control
// proves the sentence was added rather than merely present. mailboxhost.go was
// CREATED in 12711e6 carrying the warn, so no pre-warn version of that file
// exists and NO negative control is possible for it. That asymmetry is recorded
// here rather than papered over with a control that would measure nothing.
//
// WHY THESE ARMS RUN THE REAL MAIN PACKAGE FUNCTIONS IN A CHILD. `mailboxRun` and
// `mailboxHost` call os.Exit, which would kill the test binary. The child
// re-exec pattern is already this package's convention
// (mailbox_pinsfile_shape_test.go, msgrecv_pin_test.go). The child is given a
// port no other arm uses and never reaches a listener: both commands exit before
// or at the backend requirement, so no socket is left bound by this file.

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// tlsWarnChildEnv names the mode the child should run in.
const tlsWarnChildEnv = "SPORE_TLSWARN_CHILD"

// tlsWarnChildDirEnv is the scratch dir the child's mailbox needs.
const tlsWarnChildDirEnv = "SPORE_TLSWARN_DIR"

// The warn text each site emits. Matched in full enough that a rewrite dropping
// the CONDITION (non-loopback) or the REMEDY (-cert/-key) fails the arm: a warn
// that says only "WARNING" tells an operator nothing actionable.
const (
	// The REFUSAL each site now emits. These were WARN phrases until bar 5's TLS
	// half was closed; the arms below were written to fail on a fix and did, which
	// is the point -- both carried the instruction "if the behaviour improves,
	// repoint the arm rather than delete it".
	refusalPhrase = "refusing to serve cleartext HTTP on"
	// ackFlag names the deliberate-consent escape hatch. A refusal that names no
	// remedy is the same defect as a warning that names no remedy.
	ackFlag = "-allow-plaintext"
)

// TestTlsWarnChild is the child body. It does nothing unless the env var is set.
func TestTlsWarnChild(t *testing.T) {
	mode := os.Getenv(tlsWarnChildEnv)
	if mode == "" {
		t.Skip("not a child run")
	}
	dir := os.Getenv(tlsWarnChildDirEnv)

	switch mode {
	case "run-remote":
		mailboxRun([]string{"-dir", dir, "-listen", "0.0.0.0:21999", "-token", "probe"})
	case "run-loopback":
		mailboxRun([]string{"-dir", dir, "-listen", "127.0.0.1:21997", "-token", "probe"})
	case "host-remote":
		mailboxHost([]string{"-users", dir, "-listen", "0.0.0.0:21998"})
	}
	// Every one of these exits via os.Exit; reaching here means the command
	// returned normally, which no mode is expected to do.
	t.Fatalf("mailbox command returned instead of exiting; mode=%q", mode)
}

// runTlsWarnChild runs one mode in a child and returns its combined output.
func runTlsWarnChild(t *testing.T, mode string) string {
	t.Helper()
	dir := t.TempDir()
	if mode == "host-remote" {
		// mailboxHost needs at least one user directory to reach its warn.
		if err := os.MkdirAll(dir+"/u1", 0o700); err != nil {
			t.Fatalf("mkdir user dir: %v", err)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestTlsWarnChild$")
	cmd.Env = append(os.Environ(),
		tlsWarnChildEnv+"="+mode,
		tlsWarnChildDirEnv+"="+dir,
	)
	out, _ := cmd.CombinedOutput() // the exit code is not the measurement
	return string(out)
}

// TestANonLoopbackMailboxWithoutCertRefusesCleartext is the guard for the run
// site. THIS ARM ONCE PINNED A WARNING and it failed when the warning became a
// refusal -- which is what it was written to do. A guard that pins a defect must
// move when the defect is fixed, or it pins the defect for ever.
func TestANonLoopbackMailboxWithoutCertRefusesCleartext(t *testing.T) {
	out := runTlsWarnChild(t, "run-remote")
	if !strings.Contains(out, refusalPhrase) {
		t.Fatalf("`mailbox run -listen 0.0.0.0:...` with no -cert was NOT refused."+
			"\nOutput was:\n%s\n"+
			"A non-loopback bind with no certificate serves decrypted messages over "+
			"plain HTTP, and every bearer token is sent in the clear on each "+
			"request. Bar 5's TLS half is closed only while this refuses; if it "+
			"warns and serves, the exposure is back.", out)
	}
	// A refusal must name the REMEDY, not merely that something is wrong.
	if !strings.Contains(out, "-cert") || !strings.Contains(out, "-key") {
		t.Fatalf("the cleartext refusal does not name -cert/-key, so an operator "+
			"is told of an exposure with no stated remedy.\nOutput was:\n%s", out)
	}
	// ...and the deliberate-consent flag, or the refusal is a dead end.
	if !strings.Contains(out, ackFlag) {
		t.Fatalf("the cleartext refusal does not name %s, so the documented "+
			"deployment behind a TLS-terminating proxy has no way through.\n"+
			"Output was:\n%s", ackFlag, out)
	}
}

// TestAMailboxOnLoopbackIsNotRefused is the control for the run site.
func TestAMailboxOnLoopbackIsNotRefused(t *testing.T) {
	out := runTlsWarnChild(t, "run-loopback")
	if strings.Contains(out, refusalPhrase) {
		t.Fatalf("`mailbox run -listen 127.0.0.1:...` was refused as cleartext."+
			"\nOutput was:\n%s\n"+
			"A refusal that fires on loopback too would satisfy the guard above "+
			"while making the default deployment impossible -- and an operator who "+
			"hits it on the SAFE path learns to pass %s always, which is how an "+
			"acknowledgement flag becomes noise.", out, ackFlag)
	}
}

// TestANonLoopbackMailboxHostWithoutCertRefusesCleartext covers the second site.
func TestANonLoopbackMailboxHostWithoutCertRefusesCleartext(t *testing.T) {
	out := runTlsWarnChild(t, "host-remote")
	if !strings.Contains(out, refusalPhrase) {
		t.Fatalf("`mailbox host -listen 0.0.0.0:...` with no -cert was NOT refused."+
			"\nOutput was:\n%s\n"+
			"This is the multi-user surface, where a cleartext bearer token belongs "+
			"to a NAMED user, so the exposure is per-user rather than host-wide.", out)
	}
	if !strings.Contains(out, "-cert") || !strings.Contains(out, "-key") {
		t.Fatalf("the mailbox host cleartext refusal does not name -cert/-key.\n"+
			"Output was:\n%s", out)
	}
	if !strings.Contains(out, ackFlag) {
		t.Fatalf("the mailbox host refusal does not name %s.\nOutput was:\n%s",
			ackFlag, out)
	}
}

// TestControlTheRefusalReplacedAWarning is the SOURCE-LEVEL negative control.
//
// It pins the CHANGE, not merely a fact: the blob that shipped immediately before
// this commit carried the WARNING and no refusal, and the shipping source carries
// the refusal and no warning. That is what makes the arms above load-bearing --
// they are aimed at a change that happened, not at something always true.
//
// It cannot catch a refusal that compiles and never fires; the behavioural arms
// above do that by driving both commands in a child process.
func TestControlTheRefusalReplacedAWarning(t *testing.T) {
	// A LITERAL sha, never HEAD~n: history between here and there is not this
	// test's business.
	const preRefusalBlob = "ae06cf0510732e82f15ee1cd105d4cf0c3c0ab9c"
	const warnPhrase = "serving decrypted messages over plain HTTP on a non-loopback bind"

	before, err := exec.Command("git", "-C", repoRoot(t), "cat-file", "blob",
		preRefusalBlob).Output()
	if err != nil {
		t.Fatalf("read the pinned pre-refusal blob %s: %v", preRefusalBlob, err)
	}
	if !strings.Contains(string(before), warnPhrase) {
		t.Fatalf("the pinned pre-refusal source does NOT carry the warning, so it " +
			"is not the tree this change was made against and the arms above are " +
			"measuring something else")
	}
	if strings.Contains(string(before), refusalPhrase) {
		t.Fatalf("the pinned pre-refusal source ALREADY refuses, so the refusal " +
			"was always there and this commit changed nothing")
	}

	// THE PHRASE LIVES IN THE GATE, NOT THE CALL SITE. My first version read
	// mailboxcmd.go and failed with "the SHIPPING source has no cleartext
	// refusal" -- because the refusal string is emitted by
	// safehttp.CheckPlaintextBind and the call site only passes arguments. That
	// was my control reading the wrong file, not the fix being absent.
	now, err := os.ReadFile(repoRoot(t) + "/internal/safehttp/safehttp.go")
	if err != nil {
		t.Fatalf("read mailboxcmd.go: %v", err)
	}
	if !strings.Contains(string(now), refusalPhrase) {
		t.Fatalf("the SHIPPING source has no cleartext refusal; the guard above is " +
			"asserting a refusal that is not there")
	}
	callSite, err := os.ReadFile(repoRoot(t) + "/cmd/spore/mailboxcmd.go")
	if err != nil {
		t.Fatalf("read mailboxcmd.go: %v", err)
	}
	if strings.Contains(string(callSite), warnPhrase) {
		t.Fatalf("the SHIPPING source still carries the old warning, so the " +
			"refusal may not be reached")
	}

	// RECORDED, NOT ASSERTED: mailboxhost.go was created carrying its warning, so
	// its pre-refusal blob is read the same way; the asymmetry the older control
	// recorded no longer applies because both files now REFUSE and both had a
	// warning before.
	t.Logf("both mailbox surfaces moved from WARN to REFUSE in this commit; the " +
		"behavioural arms cover both, and this control covers the run site by value.")
}
