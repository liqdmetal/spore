package main

// T1 sender authentication: a pins.json that PARSES but states no allowlist.
//
// The mailbox trust anchor is a per-recipient file, `{"pins":["<hex>",...]}`.
// Its reader was written against a struct with one field, so any JSON object
// that unmarshalled without a type error produced a nil slice and returned nil:
// the mailbox then started in the documented UN-PINNED mode while the operator
// had written a file they believed armed a contact. The sharpest shape is a
// one-character typo of the key name -- `{"pin":[...]}` -- which is valid JSON,
// reads as "pins" to a human skimming the file, and arms nothing.
//
// MEASURED on the tree before this change, by driving pinsFromFile directly:
//   valid          -> 1 pin(s)
//   empty-object   -> 0 pin(s)      <- should refuse: file exists, states nothing
//   wrong-key      -> 0 pin(s)      <- should refuse: typo'd key
//   null-pins      -> 0 pin(s)      <- should refuse: no list stated
//   empty-list     -> 0 pin(s)      <- CORRECT: an allowlist stating "nobody"
// A file that parses but arms nothing is FATAL for the same reason a malformed
// one is: continuing runs an unauthenticated mailbox under a belief.
//
// STRUCTURE: every assertion drives mailboxCodec() -- the code the shipped
// binary runs -- and measures the consequence: does the process start. Nothing
// here names parsePinFile or any symbol this change adds, so the arms COMPILE
// on the pre-fix tree and fail there on BEHAVIOUR, which is what makes the
// negative control load-bearing instead of a compile error.
//
// log.Fatal ends the process, so the refusal cases run a child. Exit 0 means
// the shape was silently ignored.

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/liqdmetal/spore/internal/mailbox"
)

// pinsFileChildEnv names the pins.json body the child must start a mailbox on.
const pinsFileChildEnv = "SPORE_PINSFILE_SHAPE_CHILD"

// realSigKeyHex is a syntactically valid 32-byte Ed25519 public key (all bytes
// 0x11) for the arm-positively control. A placeholder like "ab" is not a key:
// armPins correctly refuses it with ErrBadPin, so a control built on one would
// measure the malformed-pin path rather than the well-formed one.
const realSigKeyHex = "1111111111111111111111111111111111111111111111111111111111111111"

// otherSigKeyHex is a second distinct well-formed 32-byte key (all bytes 0x22).
const otherSigKeyHex = "2222222222222222222222222222222222222222222222222222222222222222"

// startsWithPinsFile starts a real mailbox in a child process with `content`
// as its pins.json, and reports whether the process came up (exit 0).
func startsWithPinsFile(t *testing.T, content string) bool {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestPinsFileShapeChild$")
	cmd.Env = append(os.Environ(), pinsFileChildEnv+"="+content)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return true
	}
	t.Logf("child refused as expected; output: %s", out)
	return false
}

// TestPinsFileShapeChild is the child body: it builds the shipped receive codec
// against a mailbox whose pins.json holds the named body. It is not a test of
// its own and does nothing unless the env var is set.
func TestPinsFileShapeChild(t *testing.T) {
	content, ok := os.LookupEnv(pinsFileChildEnv)
	if !ok {
		t.Skip("child body; driven by startsWithPinsFile")
	}
	dir, err := os.MkdirTemp("", "spore-pinsshp")
	if err != nil {
		fmt.Println("mkdtemp:", err)
		os.Exit(2)
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, mailboxPinsFile), []byte(content), 0o600); err != nil {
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
	os.Exit(0) // reached only if a file that stated no allowlist was ignored
}

// ------------------------------------------------------------------ guards --
// Each FAILS on the pre-fix tree: there the shape returned nil silently, the
// codec came up unarmed, and the child exited 0.

func TestPinsFileWithATypoedKeyIsFatal(t *testing.T) {
	// One character short of the documented key. Valid JSON, reads as "pins".
	if startsWithPinsFile(t, `{"pin":["ab"]}`) {
		t.Fatal("a pins.json whose key is \"pin\" instead of \"pins\" started the mailbox anyway: " +
			"the operator wrote a sender allowlist and the mailbox ran un-pinned")
	}
}

func TestPinsFileWithNoPinsKeyIsFatal(t *testing.T) {
	if startsWithPinsFile(t, `{}`) {
		t.Fatal("an empty pins.json object started the mailbox anyway: " +
			"the file exists, so it must state the allowlist; running un-pinned under it is the defect")
	}
}

func TestPinsFileWithANullPinListIsFatal(t *testing.T) {
	// `null` is not an empty list: it states no list at all. An empty list says
	// "I pinned nobody"; null cannot say anything and is what a half-written
	// file looks like.
	if startsWithPinsFile(t, `{"pins":null}`) {
		t.Fatal("a pins.json stating \"pins\":null started the mailbox anyway: " +
			"that is no list, not an empty one")
	}
}

func TestPinsFileWithAnExtraKeyAlongsidePinsIsFatal(t *testing.T) {
	// The ambiguous shape is the dangerous one: the operator's file appears to
	// name two contacts, the mailbox arms one, and nothing says so.
	//
	// BOTH keys are real, and that is load-bearing. With a placeholder like "ab"
	// armPins refuses the malformed key, the child exits non-zero, and this arm
	// would pass on the PRE-FIX tree for a reason that has nothing to do with the
	// extra key -- a guard wearing a control's name. Measured: it did exactly
	// that before the key was made valid.
	body := `{"pins":["` + realSigKeyHex + `"],"pn":["` + otherSigKeyHex + `"]}`
	if startsWithPinsFile(t, body) {
		t.Fatal("a pins.json carrying a second allowlist key started the mailbox anyway: " +
			"the entries under it would be silently unenforced")
	}
}

// ----------------------------------------------------------------- controls -
// These must pass on BOTH trees. They bound the guards above: a reader that
// refused every file, or that treated the documented un-pinned mode as an
// error, fails here.

func TestPinsFileAbsentKeepsTheUnpinnedMode(t *testing.T) {
	dir := t.TempDir()
	if got := pinsFromFile(dir); got != nil {
		t.Fatalf("absent pins.json returned %v, want the documented un-pinned mode (nil)", got)
	}
}

func TestPinsFileEmptyListKeepsTheUnpinnedMode(t *testing.T) {
	if !startsWithPinsFile(t, `{"pins":[]}`) {
		t.Fatal("an EMPTY pins list refused to start the mailbox: " +
			"an empty list is an allowlist stating \"nobody\", i.e. the documented un-pinned mode")
	}
}

func TestPinsFileValidPinArmsTheMailbox(t *testing.T) {
	if !startsWithPinsFile(t, `{"pins":["`+realSigKeyHex+`"]}`) {
		t.Fatal("a well-formed pins.json refused to start the mailbox")
	}
}
