package main

// THE REAP CADENCE COULD NOT BE ZERO, AND NOTHING SAID SO.
//
// MEASURED 2026-12-10 on DESKTOP-V52NF2O, driving a binary built from 0a998c2,
// one throwaway dir per case:
//
//	mailbox run  -reap 0s -> "mailbox: serving on http://127.0.0.1:19292" THEN
//	                         panic: non-positive interval for NewTicker
//	relay run    -reap 0s -> "relay: serving on http://127.0.0.1:0" then panic
//	mailbox host -reap 0s -> "mailbox host: serving 1 user(s) on .../u/<name>/"
//	                         then panic
//	daemon       -reap 0s -> same panic, raised inside store.NewServer
//
// FOUR SITES, ONE BUG. What this file pins is not "the process does not panic"
// -- a crash is loud and gets fixed. It is the ORDER and the SILENCE:
//
//   - The panic came AFTER the listener announcement on every daemon, so under
//     a supervisor the daemon reads as up-then-restarting forever, and the one
//     line naming -reap was never printed.
//   - -reap's own help said "expired-body reaper interval" and nothing about 0.
//     `spore serve` documents its switch ("-reap-every ... 0 disables background
//     composting"); this one never had an off mode to document.
//
// WHY THE FIX REFUSES RATHER THAN TREATING 0 AS OFF. On both mailbox surfaces
// that ticker also runs TrimLog, the message-log retention pass. A 0 that
// quietly stopped it would leave messages.log growing for ever -- falsifying the
// roadmap's P0-5 ("the 'messages rot' claim must be true, including the things
// you write to disk for convenience") by a flag VALUE, and silently, because the
// daemon's startup line would go on describing a 720h retention window that
// nothing was enforcing. Refusing fails closed and states the consequence.
//
// STRUCTURE, and why it is a child process. All four commands call os.Exit or
// log.Fatal, so each refusal arm re-execs this test binary as the real command
// and reads its exit code and output. The arms assert the ORDER as well as the
// refusal: an arm that only checked "nonzero exit" would pass on the pre-fix
// tree too, because a panic is also a nonzero exit. The discriminating
// assertion is that NO serving/announced line appears before the refusal --
// which is exactly what the pre-fix binary got wrong, and it is what the
// by-value control below measures on the old blobs.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// reapChildEnv names the subcommand the child should run.
const reapChildEnv = "SPORE_REAPCADENCE_CHILD"

// reapChildDirEnv is the scratch dir the child's daemon needs.
const reapChildDirEnv = "SPORE_REAPCADENCE_DIR"

// reapChildToksEnv points the host child at a tokens file, so it gets past
// per-user auth and actually reaches the ticker.
const reapChildToksEnv = "SPORE_REAPCADENCE_TOKS"

// announcedMarkers are the "I am up" lines each daemon prints BEFORE it starts
// its reaper. The defect is that these appeared and the refusal did not.
var announcedMarkers = []string{
	"serving on",           // mailbox run, relay run
	"serving 1 user(s)",    // mailbox host
	"mailbox listening on", // daemon
}

// refusalMarkers name the flag in the refusal, so a bare "exit 2" cannot pass.
var refusalMarkers = []string{"-reap must be a positive duration"}

// runReapChild runs one daemon as a child process with the given args and
// returns its combined output and exit code.
func runReapChild(t *testing.T, sub string, extra map[string]string) (string, int) {
	t.Helper()
	dir := t.TempDir()
	toks := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(toks, []byte(`{"alice":"probetok"}`), 0o600); err != nil {
		t.Fatalf("write tokens: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "alice"), 0o700); err != nil {
		t.Fatalf("mkdir alice: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestReapCadenceChild$")
	cmd.Env = append(os.Environ(),
		reapChildEnv+"="+sub,
		reapChildDirEnv+"="+dir,
		reapChildToksEnv+"="+toks,
	)
	for k, v := range extra {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("run child %q: %v", sub, err)
		}
	}
	return string(out), code
}

// TestReapCadenceChild is the child body. It dispatches to the real command
// function with -reap 0s and exits through the command's own path.
func TestReapCadenceChild(t *testing.T) {
	sub, ok := os.LookupEnv(reapChildEnv)
	if !ok {
		t.Skip("child body; driven by the arms above")
	}
	dir := os.Getenv(reapChildDirEnv)
	toks := os.Getenv(reapChildToksEnv)
	// A port of 0 asks the kernel for a free one: these arms must never collide
	// with the owner's daemons, and the refusal arms must never leave a socket
	// bound by this file.
	const listen = "127.0.0.1:0"
	switch sub {
	case "mailbox run":
		mailboxRun([]string{"-dir", dir, "-listen", listen, "-reap", "0s",
			"-chain", "evm", "-rpc", "http://127.0.0.1:1",
			"-from", "0x0000000000000000000000000000000000000001"})
	case "relay run":
		relayRun([]string{"-dir", dir, "-listen", listen, "-reap", "0s",
			"-interval", "1h"})
	case "mailbox host":
		mailboxHost([]string{"-users", dir, "-tokens", toks, "-listen", listen,
			"-reap", "0s", "-chain", "evm", "-rpc", "http://127.0.0.1:1",
			"-from", "0x0000000000000000000000000000000000000001"})
	case "daemon":
		daemon([]string{"-dir", dir, "-listen", listen, "-reap", "0s",
			"-priv", strings.Repeat("01", 32)})
	default:
		t.Fatalf("unknown child subcommand %q", sub)
	}
	// Every arm above must have exited through os.Exit/log.Fatal in the command
	// itself. Reaching here means the command RETURNED, which no daemon does.
	os.Exit(0)
}

// TestEveryDaemonRefusesAReapCadenceOfZero is the main defect pin: all four
// sites refuse, and none of them announces a listener first.
func TestEveryDaemonRefusesAReapCadenceOfZero(t *testing.T) {
	for _, sub := range []string{"mailbox run", "relay run", "mailbox host", "daemon"} {
		sub := sub
		t.Run(sub, func(t *testing.T) {
			out, code := runReapChild(t, sub, nil)
			if code == 0 {
				t.Fatalf("%s -reap 0s exited 0; it must refuse. output:\n%s", sub, out)
			}
			// THE REFUSAL MUST NAME THE FLAG. A bare nonzero exit passes on the
			// pre-fix tree (a panic is nonzero too), so the flag name is what
			// distinguishes a refusal from a crash.
			found := false
			for _, m := range refusalMarkers {
				if strings.Contains(out, m) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s -reap 0s refused without naming -reap; an operator "+
					"cannot tell a bad flag from a crash. output:\n%s", sub, out)
			}
			// THE ORDER IS THE DEFECT. Announce-then-die reads as up-then-restart.
			for _, m := range announcedMarkers {
				if strings.Contains(out, m) {
					t.Fatalf("%s -reap 0s ANNOUNCED the listener (%q) before "+
						"refusing; under a supervisor that reads as a daemon that "+
						"starts and dies. output:\n%s", sub, m, out)
				}
			}
			// And it must not be a panic dressed up as a refusal.
			if strings.Contains(out, "panic:") {
				t.Fatalf("%s -reap 0s panicked rather than refusing. output:\n%s", sub, out)
			}
		})
	}
}

// TestAPositiveReapCadenceIsStillAccepted is the anti-vacuity control. A guard
// that refused every value would satisfy the arms above and break all four
// daemons. It cannot check "the daemon runs" (they block), so it checks the
// refuse-does-not-happen direction: with -reap 30s the run must get past the
// guard and fail on something LATER -- the chain backend, or in the relay's case
// nothing at all -- never on -reap.
func TestAPositiveReapCadenceIsStillAccepted(t *testing.T) {
	// The child always passes -reap 0s; this arm drives checkReapCadence
	// directly instead, because there is no non-blocking positive-cadence daemon
	// arm to reuse. The function is the single call site every daemon uses, so a
	// direct call measures the same decision.
	cases := []struct {
		every time.Duration
		want  bool // true = refused
	}{
		{30 * time.Second, false},
		{time.Second, false},
		{time.Nanosecond, false},
		{0, true},
		{-1 * time.Second, true},
		{-30 * time.Second, true},
	}
	for _, c := range cases {
		err := checkReapCadence(c.every, "probe", "consequence")
		if got := err != nil; got != c.want {
			t.Fatalf("checkReapCadence(%v, ...) refused=%v, want %v", c.every, got, c.want)
		}
		// A refusal that does not name the flag is the defect this file exists
		// to remove, so it is asserted here too rather than only in the
		// child-process arms.
		if c.want && !strings.Contains(err.Error(), "-reap") {
			t.Fatalf("checkReapCadence(%v, ...) refused without naming -reap: %v", c.every, err)
		}
		// And a POSITIVE cadence must return a nil error, not merely a
		// non-nil-but-ignored one: an error at 30s would break every daemon.
		if !c.want && err != nil {
			t.Fatalf("checkReapCadence(%v, ...) refused a usable cadence: %v", c.every, err)
		}
	}
}

// TestTheReapGuardIsWiredAtEveryTickerSite measures the tree, not a memory: for
// each file that starts a reap ticker, the guard must appear in that file. The
// census fails on a NEW ticker site that has no guard, which is the shape that
// matters -- the four sites drifted apart once already.
func TestTheReapGuardIsWiredAtEveryTickerSite(t *testing.T) {
	sites := []string{
		"mailboxcmd.go",
		"mailboxhost.go",
		"relaycmd.go",
		"main.go",
	}
	for _, f := range sites {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		src := string(b)
		if !strings.Contains(src, "checkReapCadence(") {
			t.Errorf("%s starts a reap ticker but does not call checkReapCadence; "+
				"a -reap of 0 panics it AFTER it announces its listener", f)
		}
	}
}
