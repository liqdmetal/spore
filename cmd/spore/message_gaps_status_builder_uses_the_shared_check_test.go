package main

// A wiring guard, deliberately kept in a file that names NO post-fix symbol:
// it compiles against the pre-fix tree, where it fails by value because
// status.go still carries the dead persistence branch and the duplicate
// warning. That gives the persistence-routing repair the same before/after
// evidence as the saturated-ledger arm.
//
// The builder must route gap reports through addMessageGapsCheck, the dead
// `else if gaps.LossPersistenceError != ""` branch must not return, and the
// duplicate message-gaps-detail warning must not survive beside the
// message-gaps check that already carries the saturation.

import (
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStatusBuilderUsesTheSharedGapCheck(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if lines := statusGoGrep(t, root, "addMessageGapsCheck(add, gaps)"); len(lines) == 0 {
		t.Fatal("status does not route gap reports through addMessageGapsCheck()")
	}
	for _, absent := range []string{"gaps.LossPersistenceError", "message-gaps-detail"} {
		if lines := statusGoGrep(t, root, absent); len(lines) > 0 {
			t.Fatalf("%q survived in status.go beside the shared check: %s", absent, strings.Join(lines, "\n"))
		}
	}
}

// statusGoGrep returns the matching lines from cmd/spore/status.go, or nil when
// git grep found none. Any other git failure is fatal: an absence check must
// not pass because git could not run.
func statusGoGrep(t *testing.T, root, pattern string) []string {
	t.Helper()
	out, err := exec.Command("git", "-C", root, "grep", "-nF", pattern, "--", "cmd/spore/status.go").CombinedOutput()
	if err == nil {
		return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return nil
	}
	t.Fatalf("git grep %q failed: %v: %s", pattern, err, out)
	return nil
}
