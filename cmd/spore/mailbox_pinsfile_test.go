package main

// T1 sender authentication for the HOSTED path.
//
// `spore mailbox run` arms secure.Codec.Pin from its -pin flag. `spore mailbox
// host` serves N mailboxes from ONE process behind ONE listener and registered
// NO -pin flag at all, so pinsFromFlags always returned nil there: the only
// mode that serves remote users could never arm sender authentication, and
// docs/SENDER_AUTH.md:31's promise held for the library and not the product.
//
// A host-level flag would be the WRONG fix, and these tests pin that: it would
// arm one operator's contact list on every tenant's inbox, so alice pinning her
// friend would silently refuse bob's mail. The allowlist is per-recipient data,
// so it lives in the recipient's own directory (pins.json) and both
// subcommands reach it through the one codec constructor they already share.
//
// STRUCTURE: every assertion drives mailboxCodec() and measures the CONSEQUENCE
// a user can observe -- does a given sender's mail decode. Nothing here names
// pinsFromFile or any other symbol the change adds, so every case COMPILES on
// the pre-fix tree and fails there by behaviour, not by a missing symbol. The
// flags are registered exactly as `mailbox host` registers them: chain flags
// and no -pin.

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// hostRegisters is what `spore mailbox host` registers today: no sender pins.
func hostRegisters(fs *flag.FlagSet) {}

// writePins drops a per-mailbox allowlist into the mailbox's own directory.
func writePins(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "pins.json"), []byte(content), 0o600); err != nil {
		t.Fatalf("write pins.json: %v", err)
	}
}

// ---------------------------------------------------------------- the pins --
// Both fail on the pre-fix tree: there, the file is not read at all, so the
// mailbox runs unarmed and decodes mail from a sender the operator never named.

func TestHostedMailboxRefusesAMessageFromAnUnpinnedSender(t *testing.T) {
	r := newPinRig(t)
	writePins(t, r.mailbox.Dir(), `{"pins":["`+r.hexOther+`"]}`)
	if r.decodes(t, hostRegisters) {
		t.Fatal("hosted mailbox whose pins.json names a DIFFERENT key still decoded alice's mail: " +
			"the per-mailbox allowlist was not read, so the tenant ran unauthenticated while " +
			"the operator believed a contact was pinned")
	}
}

func TestHostedMailboxDecodesThePinnedSender(t *testing.T) {
	r := newPinRig(t)
	writePins(t, r.mailbox.Dir(), `{"pins":["`+r.hexAlice+`"]}`)
	if !r.decodes(t, hostRegisters) {
		t.Fatal("hosted mailbox that pinned alice's OWN key refused alice's mail: " +
			"an arming that rejects the pinned contact is the worst failure available here")
	}
}

// ----------------------------------------------------------------- controls --
// These must pass on BOTH trees. They bound the pins above: a "fix" that
// refused everything, or that read a file into every tenant, fails here.

func TestHostedMailboxWithNoPinFileKeepsTheUnpinnedMode(t *testing.T) {
	r := newPinRig(t)
	if !r.decodes(t, hostRegisters) {
		t.Fatal("absent pins.json must stay the documented un-pinned mode, not a refusal")
	}
}

func TestHostedMailboxWithAnEmptyPinListKeepsTheUnpinnedMode(t *testing.T) {
	r := newPinRig(t)
	writePins(t, r.mailbox.Dir(), `{"pins":[]}`)
	if !r.decodes(t, hostRegisters) {
		t.Fatal("an EMPTY pins list must behave like an absent one; only a non-empty list arms enforcement")
	}
}

func TestHostedMailboxIgnoresAnotherMailboxsPinFile(t *testing.T) {
	// Two tenants in one host process must not share one allowlist: alice's
	// pins.json lives in alice's dir and says nothing about bob's inbox.
	alice := newPinRig(t)
	bob := newPinRig(t)
	writePins(t, alice.mailbox.Dir(), `{"pins":["`+alice.hexOther+`"]}`)
	if !bob.decodes(t, hostRegisters) {
		t.Fatal("a second mailbox decoded nothing because a DIFFERENT mailbox's pins.json armed it: " +
			"the allowlist leaked across tenants")
	}
}

// TestHostedMailboxMalformedPinFileIsFatal proves the malformed case is a
// REFUSAL, not a shrug. A file that cannot be parsed leaves the codec unarmed,
// so continuing would run the mailbox in the documented un-pinned mode while
// the operator believes a trust anchor is armed -- every "from X" display then
// honest-looking and unenforced. log.Fatal ends the process, so this runs a
// child: exit 0 means the malformed file was IGNORED.
func TestHostedMailboxMalformedPinFileIsFatal(t *testing.T) {
	if os.Getenv("SPORE_PINSFILE_CHILD") == "1" {
		dir, err := os.MkdirTemp("", "spore-pinsft")
		if err != nil {
			fmt.Println("mkdtemp:", err)
			os.Exit(2)
		}
		defer os.RemoveAll(dir)
		if err := os.WriteFile(filepath.Join(dir, "pins.json"), []byte(`{"pins":[`), 0o600); err != nil {
			fmt.Println("write:", err)
			os.Exit(2)
		}
		m, err := mailbox.Open(dir, nil)
		if err != nil {
			fmt.Println("open:", err)
			os.Exit(2)
		}
		fs := flag.NewFlagSet("mailbox host", flag.ContinueOnError)
		fs.String("chain", "evm", "chain backend")
		_ = mailboxCodec(fs, m, "mailbox")
		os.Exit(0) // reached only if the malformed allowlist was silently ignored
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestHostedMailboxMalformedPinFileIsFatal$")
	cmd.Env = append(os.Environ(), "SPORE_PINSFILE_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("a malformed pins.json started a mailbox anyway (child exit 0): "+
			"the operator would run unauthenticated while believing a key was pinned\n%s", out)
	}
}
