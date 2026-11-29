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
	runWarnPhrase  = "serving decrypted messages over plain HTTP on a non-loopback bind"
	hostWarnPhrase = "serving on a non-loopback bind without TLS"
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

// TestANonLoopbackMailboxWithoutCertWarnsAboutTls is the guard for the run site.
func TestANonLoopbackMailboxWithoutCertWarnsAboutTls(t *testing.T) {
	out := runTlsWarnChild(t, "run-remote")
	if !strings.Contains(out, runWarnPhrase) {
		t.Fatalf("`mailbox run -listen 0.0.0.0:...` with no -cert printed no TLS "+
			"warning.\nOutput was:\n%s\n"+
			"A non-loopback bind with no certificate serves decrypted messages "+
			"over plain HTTP, and every bearer token is sent in the clear on "+
			"each request. Bar 5's residual names this warn as the open half; if "+
			"the warn is gone the bar is describing a tree that no longer exists.",
			out)
	}
	// The warn must name the REMEDY, not merely that something is wrong.
	if !strings.Contains(out, "-cert") || !strings.Contains(out, "-key") {
		t.Fatalf("the TLS warning does not name -cert/-key, so an operator is "+
			"told of an exposure with no stated remedy.\nOutput was:\n%s", out)
	}
}

// TestAMailboxOnLoopbackDoesNotWarnAboutTls is the control for the run site.
func TestAMailboxOnLoopbackDoesNotWarnAboutTls(t *testing.T) {
	out := runTlsWarnChild(t, "run-loopback")
	if strings.Contains(out, runWarnPhrase) {
		t.Fatalf("`mailbox run -listen 127.0.0.1:...` warned about plain HTTP on a "+
			"non-loopback bind.\nOutput was:\n%s\n"+
			"A warning printed unconditionally would satisfy the guard above "+
			"while training every operator to ignore it.", out)
	}
}

// TestANonLoopbackMailboxHostWithoutCertWarnsAboutTls covers the second site.
func TestANonLoopbackMailboxHostWithoutCertWarnsAboutTls(t *testing.T) {
	out := runTlsWarnChild(t, "host-remote")
	if !strings.Contains(out, hostWarnPhrase) {
		t.Fatalf("`mailbox host -listen 0.0.0.0:...` with no -cert printed no TLS "+
			"warning.\nOutput was:\n%s\n"+
			"This is the multi-user surface, where a cleartext bearer token "+
			"belongs to a NAMED user, so the exposure is per-user rather than "+
			"host-wide.", out)
	}
	if !strings.Contains(out, "-cert") || !strings.Contains(out, "-key") {
		t.Fatalf("the mailbox host TLS warning does not name -cert/-key.\n"+
			"Output was:\n%s", out)
	}
}

// TestControlTheRunWarnWasAddedNotMerelyPresent is the SOURCE-LEVEL negative
// control: the pre-warn blob must lack the text the arm above requires.
//
// It cannot catch a warn that compiles and never fires -- the behavioural arms
// above do that. What it proves is the narrower thing worth proving: this
// sentence was ADDED in a commit, so the guard is aimed at a change rather than
// at something that was always there.
func TestControlTheRunWarnWasAddedNotMerelyPresent(t *testing.T) {
	// The parent of 79fb246 ("fix: P0 hardening + sender authentication"), the
	// commit that introduced the warning. A LITERAL sha, never HEAD~n: the
	// history between here and there is not this test's business.
	const preWarnBlob = "8e42819b49d772f9a87e8bee44397f2c1bd2f61a"

	out, err := exec.Command("git", "-C", repoRoot(t), "cat-file", "blob",
		preWarnBlob).Output()
	if err != nil {
		t.Fatalf("read the pinned pre-warn blob %s: %v", preWarnBlob, err)
	}
	if strings.Contains(string(out), runWarnPhrase) {
		t.Fatalf("the pinned pre-warn source ALREADY carries the TLS warning, so " +
			"it is not the tree this guard was written about and the arms above " +
			"measure something that was always there")
	}

	now, err := os.ReadFile(repoRoot(t) + "/cmd/spore/mailboxcmd.go")
	if err != nil {
		t.Fatalf("read mailboxcmd.go: %v", err)
	}
	if !strings.Contains(string(now), runWarnPhrase) {
		t.Fatalf("the SHIPPING source has no TLS warning; the guard above is " +
			"asserting a warn that is not there")
	}

	// RECORDED, NOT ASSERTED: mailboxhost.go was created in 12711e6 carrying its
	// warn, so there is no pre-warn version of that file and no negative control
	// is possible for the second site. Say so where the next reader will look,
	// rather than let the asymmetry look like an oversight.
	t.Logf("mailboxhost.go has no pre-warn version: it was created by 12711e6 with " +
		"the warning already present, so only the run site above has a negative " +
		"control. The behavioural arms cover both sites.")
}
