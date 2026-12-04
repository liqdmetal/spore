// The refusal trailer named ONE cause and printed under EVERY population.
//
// # THE MEASURED DEFECT
//
// `reportRefusals` ended with a fixed sentence:
//
//	fmt.Println("(a refusal is enforcement, not an outage: sender_not_pinned
//		means the signer is not in your -pin list, and the remedy is to pin it
//		if you trust it — not to ignore the payload)")
//
// It printed whenever `len(parts) > 0`, i.e. whenever ANY cause had a count,
// without ever asking whether `sender_not_pinned` was one of them.
//
// MEASURED 2026-12-04 with the shipping binary over mailbox dirs that differed
// only in `refusals.json`:
//
//	{"undecryptable": 3}                          -> trailer said sender_not_pinned
//	{"no_receive_key": 1}                         -> trailer said sender_not_pinned
//	{"sender_not_pinned": 5, "undecryptable": 2}  -> same trailer
//
// Two of those three populations contain NO `sender_not_pinned` count at all,
// so the one sentence an operator was given described a cause that did not
// occur and said nothing about the causes that did.
//
// # WHY IT MATTERS MORE HERE THAN ANYWHERE ELSE
//
// The remedies are opposite and only one is ever right:
//
//	sender_not_pinned   a human refused a signer the mailbox does not trust
//	                    -> pin it, or accept the loss
//	undecryptable       the payload did not authenticate, and the envelope
//	                    format cannot say which of four situations it was
//	                    -> check the channel and the key, NOT the pin list
//	no_receive_key      the operator never passed -key -> pass it
//
// Sending a reader to inspect a pin list when the fix is a flag is the same
// class this package has been closing all week, on the surface whose entire
// stated purpose is telling an operator WHY mail was dropped.
//
// # THE FIX
//
// The trailer states the general fact (true of every refusal) and then explains
// ONLY the causes present in this record, looked up in `refusalRemedies`. A
// cause with no sentence gets no sentence rather than a borrowed one.
//
// # THE CONTROL IS BY VALUE AND IT BUILDS
//
// A source-text assertion would pass on a tree that merely mentions everything,
// so the negative control compiles the PRE-FIX `mailboxcmd.go` with
// `go build -overlay`, runs the resulting binary against a record holding only
// `no_receive_key`, and requires it to name `sender_not_pinned` anyway. It then
// runs the CURRENT tree's binary on the same record and requires it NOT to.
package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// preFixBlob is cmd/spore/mailboxcmd.go at 5c4612e, before this change.
//
// Pinned as a literal blob sha, never as a revision expression: `HEAD~1` slides
// forward with every later commit that never touched this file, which turns a
// by-value control into a by-position one.
const preFixBlob = "5b9852011aa94dea2d0359383265c8ff817a0a67"

// buildCmdSpore compiles ./cmd/spore, optionally with mailboxcmd.go replaced by
// `source` through go build's -overlay flag.
func buildCmdSpore(t *testing.T, source []byte) string {
	t.Helper()

	out := filepath.Join(t.TempDir(), "spore.exe")
	args := []string{"build", "-o", out}

	if source != nil {
		replacement := filepath.Join(t.TempDir(), "mailboxcmd.go")
		if err := os.WriteFile(replacement, source, 0o644); err != nil {
			t.Fatalf("write replacement: %v", err)
		}
		abs, err := filepath.Abs("mailboxcmd.go")
		if err != nil {
			t.Fatalf("abs: %v", err)
		}
		overlay, err := json.Marshal(map[string]map[string]string{
			"Replace": {abs: replacement},
		})
		if err != nil {
			t.Fatalf("marshal overlay: %v", err)
		}
		overlayPath := filepath.Join(t.TempDir(), "overlay.json")
		if err := os.WriteFile(overlayPath, overlay, 0o644); err != nil {
			t.Fatalf("write overlay: %v", err)
		}
		args = append(args, "-overlay", overlayPath)
	}

	args = append(args, ".")
	build := exec.Command("go", args...)
	build.Dir = "."
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", out, err, output)
	}
	return out
}

// refusalOutput runs `spore mailbox list` over a mailbox dir whose
// refusals.json holds exactly `counts`.
func refusalOutput(t *testing.T, binary string, counts map[string]int) string {
	t.Helper()

	dir := t.TempDir()
	data, err := json.Marshal(counts)
	if err != nil {
		t.Fatalf("marshal counts: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "refusals.json"), data, 0o644); err != nil {
		t.Fatalf("write refusals: %v", err)
	}

	list := exec.Command(binary, "mailbox", "list", "-dir", dir)
	output, _ := list.CombinedOutput()
	return string(output)
}

func TestControlThePreFixTrailerNamesACauseThatNeverOccurred(t *testing.T) {
	source, err := exec.Command("git", "cat-file", "blob", preFixBlob).Output()
	if err != nil {
		t.Fatalf("materialise pre-fix blob %s: %v", preFixBlob, err)
	}

	// Guard the CONTROL itself: if the pinned blob no longer carries the fixed
	// trailer, or already carries the remedy table, it is not pre-fix and this
	// arm would measure nothing.
	if !strings.Contains(string(source), "sender_not_pinned means") {
		t.Fatal("the pinned blob does not carry the fixed trailer, so this control " +
			"is not measuring the defect it names")
	}
	if strings.Contains(string(source), "refusalRemedies") {
		t.Fatal("the pinned blob already carries refusalRemedies, so it is not pre-fix")
	}

	preFix := buildCmdSpore(t, source)
	output := refusalOutput(t, preFix, map[string]int{"no_receive_key": 1})

	// The record holds ONLY no_receive_key. The pre-fix trailer talks about
	// sender_not_pinned regardless, and never states the remedy that is a flag.
	if !strings.Contains(output, "sender_not_pinned") {
		t.Fatalf("expected the PRE-FIX trailer to name sender_not_pinned for a "+
			"record holding only no_receive_key; output:\n%s", output)
	}
	if strings.Contains(output, "pass -key") {
		t.Fatalf("the PRE-FIX tree already states the no_receive_key remedy, so "+
			"this control is not measuring the defect; output:\n%s", output)
	}
}

func TestTheTrailerExplainsOnlyCausesTheRecordHolds(t *testing.T) {
	current := buildCmdSpore(t, nil)

	keyOnly := refusalOutput(t, current, map[string]int{"no_receive_key": 1})
	if strings.Contains(keyOnly, "sender_not_pinned means") {
		t.Fatalf("a record holding only no_receive_key still got the "+
			"sender_not_pinned sentence:\n%s", keyOnly)
	}
	if !strings.Contains(keyOnly, "pass -key") {
		t.Fatalf("a record holding no_receive_key did not state its own remedy:\n%s", keyOnly)
	}
	if !strings.Contains(keyOnly, "no_receive_key:") {
		t.Fatalf("the present cause was not explained by name:\n%s", keyOnly)
	}

	// The cause that IS present must be explained, and the one that is not must
	// not be. Both directions, or a trailer that explains nothing passes.
	unpinned := refusalOutput(t, current, map[string]int{"sender_not_pinned": 2})
	if !strings.Contains(unpinned, "sender_not_pinned:") {
		t.Fatalf("a record holding sender_not_pinned did not explain it:\n%s", unpinned)
	}
	if strings.Contains(unpinned, "pass -key") {
		t.Fatalf("a record with NO no_receive_key still got its remedy:\n%s", unpinned)
	}

	// Mixed record: every present cause explained, absent causes silent.
	mixed := refusalOutput(t, current, map[string]int{"sender_not_pinned": 5, "undecryptable": 2})
	for _, present := range []string{"sender_not_pinned:", "undecryptable:"} {
		if !strings.Contains(mixed, present) {
			t.Fatalf("mixed record did not explain %q:\n%s", present, mixed)
		}
	}
	if strings.Contains(mixed, "pass -key") {
		t.Fatalf("mixed record explained a cause it does not hold:\n%s", mixed)
	}
}
