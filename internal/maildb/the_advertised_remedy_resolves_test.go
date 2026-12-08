package maildb

// A REFUSAL THAT NAMES A COMMAND THE BINARY DOES NOT HAVE IS NOT A REMEDY.
//
// MEASURED 2026-12-22 at 4dc6e18, driving the real refused save: a store that
// crosses StoreCap returns
//
//      maildb: store is full: this store would be 524288 bytes, over the
//      524288-byte limit its own loader enforces, so it was NOT written;
//      free space with `spore mail purge -older-than <duration>` and retry
//
// and `spore mail ...` DOES NOT EXIST. `cmd/spore/main.go` dispatches 50
// top-level commands and `mail` is not one of them -- `grep -c 'case "mail":'
// cmd/spore/main.go` is 0. The real invocation is `spore msg mail -db PATH
// purge -older-than DUR`, because `msgMail` is reached only through the `msg`
// arm (`main.go:92` routes `os.Args[2] == "mail"` to msgE2) and `e2cmd.go:63`
// holds the `case "mail":` that calls it.
//
// SO THE ONE OCCASION A USER SEES THIS MESSAGE IS THE ONE OCCASION THE MESSAGE
// IS USELESS: their store is full, the store refuses to answer them again, and
// the escape hatch it prints fails on its own first token. A remedy that cannot
// be followed is worse than none, because it reads as a solution and sends the
// operator looking for a bug in their shell.
//
// WHY THE PIN MEASURES THE DISPATCH AND NOT THE SENTENCE. Asserting the message
// contains the substring "msg mail" would pass on any future edit that renames
// the command again -- it pins a memory of today's CLI, which is the defect
// this file is about. The predicate below reads the two Go files that OWN the
// dispatch and requires the advertised words to resolve there, so renaming the
// command reddens this pin instead of silently re-stranding the message. That
// is the same predicate-based shape as cmd/spore/roadmap_open_items_match_the_
// tree_test.go: measure the tree, not a stored copy of the tree.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// remedyCmdRe pulls the backticked invocation out of a refusal sentence.
var remedyCmdRe = regexp.MustCompile("`(spore [^`]+)`")

// cliSource reads one of the two files that own the CLI dispatch.
func cliSource(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	// internal/maildb -> repo root
	for i := 0; i < 6; i++ {
		p := filepath.Join(dir, "cmd", "spore", name)
		if b, err := os.ReadFile(p); err == nil {
			return string(b)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("cannot find cmd/spore/%s above %s", name, dir)
	return ""
}

// remedyResolves reports whether an advertised invocation is actually dispatched
// by this binary, and if not, which word is the dead end.
//
// Both sources are ARGUMENTS rather than reads, so each direction can be
// asserted by value against text this test owns. A predicate that read the
// files itself could only ever be exercised one way.
func remedyResolves(invocation, mainSrc, e2Src string) (bool, string) {
	fields := strings.Fields(invocation)
	if len(fields) < 3 {
		return false, "not enough words to name a command and a subcommand"
	}
	if fields[0] != "spore" {
		return false, "does not start with the binary's own name"
	}
	top, sub := fields[1], fields[2]

	// The top-level command must be a case arm of the main switch.
	if !strings.Contains(mainSrc, `case "`+top+`":`) {
		return false, "top-level command " + top + " is not a case arm of cmd/spore/main.go"
	}
	// The subcommand must be reached from that arm: either an os.Args[2]
	// comparison in the same switch, or a case arm in the file the arm calls.
	if strings.Contains(mainSrc, `os.Args[2] == "`+sub+`"`) {
		return true, ""
	}
	if strings.Contains(e2Src, `case "`+sub+`":`) {
		return true, ""
	}
	return false, "subcommand " + sub + " is not reached from the " + top + " arm"
}

// TestTheStoreFullRemedyNamesACommandTheBinaryHas is THE GUARD.
//
// It drives the real refused save -- no synthetic error string -- and measures
// the sentence the operator actually sees.
func TestTheStoreFullRemedyNamesACommandTheBinaryHas(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.json")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open fresh: %v", err)
	}
	_, refusal, _ := fillUntilFull(t, db, path)
	if refusal == nil {
		t.Fatalf("no refusal at all: the store grew past %d bytes without "+
			"refusing, so there is no remedy sentence to measure", StoreCap)
	}

	msg := refusal.Error()
	found := remedyCmdRe.FindStringSubmatch(msg)
	if len(found) < 2 {
		t.Fatalf("the refusal names no backticked command, so it offers no "+
			"remedy at all: %q", msg)
	}
	advertised := found[1]

	ok, why := remedyResolves(advertised, cliSource(t, "main.go"), cliSource(t, "e2cmd.go"))
	if !ok {
		t.Fatalf("the store refuses further writes and tells the operator to run "+
			"`%s`, but %s. A remedy that cannot be run is worse than none: it "+
			"reads as a solution while the store stays full", advertised, why)
	}

	// `-db` is not optional: msgMail exits 2 without it, so a remedy that
	// omits it strands the operator one step later instead of one step
	// sooner. The command must be followable AS PRINTED.
	if !strings.Contains(advertised, "-db") {
		t.Fatalf("the remedy `%s` omits -db, but `spore msg mail` exits 2 with "+
			"\"-db PATH is required\", so it cannot be followed as printed",
			advertised)
	}
}

// TestTheRemedyPredicateFiresOnADeadCommand is the NEGATIVE CONTROL, by value.
//
// It is the sentence this tree shipped at 4dc6e18. The predicate must reject
// it, or it cannot detect the defect the guard exists for -- and the control
// would be green on the very blob that made this file necessary.
func TestTheRemedyPredicateFiresOnADeadCommand(t *testing.T) {
	mainSrc := cliSource(t, "main.go")
	e2Src := cliSource(t, "e2cmd.go")

	preFix := "spore mail purge -older-than <duration>"
	if ok, why := remedyResolves(preFix, mainSrc, e2Src); ok {
		t.Fatalf("the predicate ACCEPTED the pre-fix remedy `%s`, which this "+
			"tree does not dispatch; a control that passes on the defect "+
			"measures nothing", preFix)
	} else if why == "" {
		t.Fatal("the predicate rejected the pre-fix command but gave no reason")
	}

	// And it must ACCEPT the shape it is meant to accept, or it reddens every
	// correct future edit and gets deleted.
	if ok, why := remedyResolves("spore msg mail -db p purge -older-than 720h", mainSrc, e2Src); !ok {
		t.Fatalf("the predicate rejected the real invocation (%s), so it would "+
			"redden this guard on a correct tree", why)
	}

	// A third arm: `spore msg` alone is a real command but carries no purge
	// subcommand, so the predicate must not stop at the first word it knows.
	if ok, _ := remedyResolves("spore msg nosuchthing -db p", mainSrc, e2Src); ok {
		t.Fatal("the predicate accepted a subcommand that nothing dispatches, " +
			"so it only checks the top-level word")
	}
}