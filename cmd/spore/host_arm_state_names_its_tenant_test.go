// `mailbox host` announced every tenant's pin state under ONE name.
//
// THE DEFECT. `mailbox host` serves N mailboxes from one process behind one
// listener. Every other per-tenant line in mailboxhost.go names its tenant --
// "[%s] new %s message", "[%s] reaped", "[%s] log trim" -- and the codec line
// did not: it passed the constant "mailbox host".
//
// MEASURED 2026-12-10 in a detached probe over two mailboxes served by the same
// process, one whose pins.json arms a key and one with no pins.json:
//
//   alice (armed)   mailbox host: sender pinning ARMED - 1 key(s); mail signed
//                   by any other key will not decode
//   bob (unarmed)   mailbox host: sender pinning NOT ARMED - no keys in
//                   pins.json, and this command registers no -pin flag at all,
//                   so any validly-signed envelope decodes ...
//
// Neither line names alice or bob. An operator hosting N tenants read N
// announcements and could attribute none of them.
//
// WHY THIS IS NOT A STYLING CHOICE. ARMED beside NOT ARMED is a decision about
// ONE person's trust anchor and the two remedies are OPPOSITE: one means "a
// pinned contact is being enforced", the other means "this tenant's sender
// authentication is attribution only". Swapping them means either believing a
// mailbox is protected when it is not, or hunting a refusal that is not
// happening. A malformed pin is worse: `check`'s message carries the same
// scope, so `mailbox host: -pin "zz" is not a usable sender key` named no
// directory and one bad tenant looked like every tenant.
//
// WHAT IS ASSERTED
//     PREMISE
//         * both tenants really do produce an arm-state line, so the arms below
//           are not comparing two silences
//     GUARD (each fails on the behaviour described above)
//         * the armed tenant's line names that tenant
//         * the unarmed tenant's line names that tenant
//         * the two lines are NOT byte-identical, which is what an operator
//           actually needs
//     OVER-REACH
//         * a tenant named "host" is still attributable -- the scope must not be
//           reconstructed by string surgery that a user name can forge
//         * the ARMED/NOT ARMED wording itself is unchanged, so the fix does not
//           quietly reword the security claim
//     BY VALUE
//         * the pinned pre-fix blob c7a45b00's call site must contain the bare
//           constant and NO tenant, or the control is not measuring the defect

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// hostArmPreFixBlob is cmd/spore/mailboxhost.go at HEAD before this fix.
const hostArmPreFixBlob = "c7a45b007641e979fa81469522e7f1fcbea14408"

// hostArmPinnedKey is a 32-byte Ed25519 public key in the hex shape a pins.json
// carries.
const hostArmPinnedKey = "0000000000000000000000000000000000000000000000000000000000000001"

// hostArmFlagSet is the FlagSet `mailbox host` really has: it registers NO -pin
// flag. Measured by driving the built binary -- `mailbox host -pin 00ff` exits
// with "flag provided but not defined: -pin".
func hostArmFlagSet(t *testing.T) *flag.FlagSet {
	t.Helper()
	fs := flag.NewFlagSet("mailbox host", flag.ContinueOnError)
	fs.String("chain", "evm", "")
	fs.String("rpc", "http://127.0.0.1:9", "")
	fs.String("rpc-login", "", "")
	return fs
}

// hostArmMailbox makes a real mailbox dir, optionally with pins.json holding
// exactly one pinned key.
func hostArmMailbox(t *testing.T, root, name string, pins []string) *mailbox.Mailbox {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if pins != nil {
		body, err := json.Marshal(map[string][]string{"pins": pins})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, mailboxPinsFile), body, 0o600); err != nil {
			t.Fatalf("write %s: %v", mailboxPinsFile, err)
		}
	}
	m, err := mailbox.Open(dir, nil)
	if err != nil {
		t.Fatalf("open mailbox %s: %v", name, err)
	}
	return m
}

// hostArmLog runs the SHIPPING mailboxCodec for one tenant and returns what it
// logged, through the same scope `mailbox host` passes at its call site.
func hostArmLog(t *testing.T, fs *flag.FlagSet, m *mailbox.Mailbox, name string) string {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	_ = mailboxCodec(fs, m, hostCodecScope(name))
	return buf.String()
}

func TestHostArmStateNamesItsTenant(t *testing.T) {
	root := t.TempDir()
	fs := hostArmFlagSet(t)
	alice := hostArmMailbox(t, root, "alice", []string{hostArmPinnedKey})
	bob := hostArmMailbox(t, root, "bob", nil)

	aliceLog := hostArmLog(t, fs, alice, "alice")
	bobLog := hostArmLog(t, fs, bob, "bob")

	// PREMISE: both produce a line, so the arms below compare two statements
	// rather than one statement and a silence.
	if !strings.Contains(aliceLog, "sender pinning ARMED") {
		t.Fatalf("premise: the armed tenant logged no ARMED line, so every arm "+
			"below measures nothing. log=%q", aliceLog)
	}
	if !strings.Contains(bobLog, "sender pinning NOT ARMED") {
		t.Fatalf("premise: the unarmed tenant logged no NOT ARMED line. log=%q", bobLog)
	}

	// GUARD 1: the armed line names its tenant.
	if !strings.Contains(aliceLog, "alice") {
		t.Errorf("the ARMED line does not name its tenant, so an operator "+
			"serving N mailboxes cannot tell whose trust anchor is armed. log=%q",
			aliceLog)
	}
	// GUARD 2: the unarmed line names its tenant.
	if !strings.Contains(bobLog, "bob") {
		t.Errorf("the NOT ARMED line does not name its tenant. log=%q", bobLog)
	}
	// GUARD 3: the two lines differ, which is the operator-visible fact.
	if aliceLog == bobLog {
		t.Errorf("armed and unarmed tenants log byte-identical lines: %q", aliceLog)
	}

	// OVER-REACH 1: a tenant literally named "host" stays attributable. The
	// scope is built by wrapping the name, never by splicing it into the old
	// constant, so a user directory called "host" cannot forge another's line.
	odd := hostArmMailbox(t, root, "host", []string{hostArmPinnedKey})
	oddLog := hostArmLog(t, fs, odd, "host")
	if !strings.Contains(oddLog, "mailbox host [host]") {
		t.Errorf("a tenant named \"host\" must still render unambiguously; the "+
			"scope must wrap the name rather than splice it. log=%q", oddLog)
	}
	// OVER-REACH 2: the security wording is untouched by this fix.
	if !strings.Contains(aliceLog, "mail signed by any other key will not decode") {
		t.Errorf("the ARMED sentence changed; this fix is about WHOSE line it "+
			"is, not what it claims. log=%q", aliceLog)
	}
}

func TestHostArmStatePrefixControl(t *testing.T) {
	// BY VALUE: the pre-fix call site must carry the bare constant and no
	// tenant. Read from the blob, not from HEAD, because a re-point to HEAD
	// would silently compare the fix with itself.
	out, err := hostArmGitBlob(hostArmPreFixBlob)
	if err != nil {
		t.Fatalf("cannot read the pre-fix blob %s: %v -- this control cannot "+
			"measure a tree it cannot find", hostArmPreFixBlob, err)
	}
	body := string(out)
	site := `mailboxCodec(fs, b.mb, "mailbox host")`
	if !strings.Contains(body, site) {
		t.Fatalf("the pre-fix blob no longer carries the defect this pin "+
			"describes (%q), so the arms above are not measuring it", site)
	}
	if strings.Contains(body, "hostCodecScope") {
		t.Fatalf("the pre-fix blob already carries hostCodecScope, so this "+
			"control is reading fixed code and measures nothing")
	}
}

// hostArmGitBlob reads a pinned blob out of this repository, so the control
// never depends on the working copy. Named apart from any other helper in the
// package on purpose: a duplicate symbol is a build error, and a control that
// dies of a build error has measured nothing.
func hostArmGitBlob(sha string) ([]byte, error) {
	cmd := exec.Command("git", "cat-file", "blob", sha)
	cmd.Dir = filepath.Join("..", "..")
	return cmd.Output()
}
