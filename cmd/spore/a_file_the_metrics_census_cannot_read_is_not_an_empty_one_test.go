package main

// A .go file the metrics census COULD NOT READ was counted as one that does not
// register the endpoint.
//
// # WHAT WAS MEASURED
//
// `metricsHandlersInSpore` walks the non-test .go files of cmd/spore and asks
// `metricsRegistersInSource` about each. Two failure modes exist for a file it
// cannot examine, and they disagreed:
//
//	b, err := os.ReadFile(...)
//	if err != nil {
//	        continue          <-- RECORDED AS "NOT SHIPPED", in silence
//	}
//	...
//	if err != nil {           <-- in metricsRegistersInSource
//	        t.Fatalf(...)     <-- stated loudly
//	}
//
// A file that does not PARSE was deliberately fatal, with a comment saying why:
// "A predicate that shrugs at a file it cannot read answers 'not shipped' for a
// file it never saw, which is the absence-as-zero shape this census exists to
// refuse." The read path did exactly the shrugging that comment forbids.
//
// MEASURED 2026-12-09 on DESKTOP-V52NF2O at blob ecbfcd0d, driving the shipped
// predicate over two package trees that differ ONLY in whether the registering
// file can be read. Both trees hold a file named metrics.go whose target
// declares mux.HandleFunc("/metrics", nil); in the second it is a broken
// symlink, so os.ReadDir lists it (IsDir false, name ends in .go) and
// os.ReadFile fails:
//
//	control, readable        -> [metrics.go]   (1 handler)
//	same name, unreadable    -> []             (0 handlers)
//
// The package reported "no /metrics handler" while holding one the census never
// opened. Both directions of that error are the same defect; this is the
// direction that looks like diligence, because the census returns a confident
// zero rather than an error.
//
// WHAT THE GUARD REQUIRES
//
// A census that cannot read a candidate file must FAIL, naming the file, rather
// than answering. The repo already holds the rule -- the parse branch states it
// -- so this is the read branch being brought to the rule it was written beside.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// : `cmd/spore/roadmap_open_items_match_the_tree_test.go` before this fix.
// : LITERAL, never HEAD~1, and never HEAD.
const metricsPreFixBlob = "ecbfcd0d80d8a5c780c0189ae0e82d7d74428f3a"

// : The idiom the fix removes, quoted so the pin can PROVE the pinned tree still
// : carries the defect instead of trusting that a sha names the right tree.
const metricsPreFixIdiom = "b, err := os.ReadFile(filepath.Join(dir, e.Name()))\n\t\tif err != nil {\n\t\t\tcontinue\n\t\t}"

// : The live tree's marker: the read branch now refuses to answer.
// : The live tree's marker. It cannot be the sentence the READ branch prints:
// : the PRE-EXISTING parse branch in the same file already says "the metrics
// : census cannot read this file, so it cannot say whether the endpoint
// : shipped", so that phrasing is present in the pre-fix blob and a
// : containment check on it reported the pinned tree as already fixed. Caught
// : by running the control. The split into an error-returning walk is what is
// : genuinely new, so that is what the sentinel names.
const metricsFixedSentence = "func metricsHandlersInDir"

// registerSrc is a real /metrics registration, so a tree holding it is shipped
// if and only if the census actually reads the file.
const registerSrc = "package main\n\nimport \"net/http\"\n\nfunc mount(m *http.ServeMux) {\n\tm.HandleFunc(\"/metrics\", nil)\n}\n"

// metricsRegisteringTree builds a cmd/spore holding ONE file named metrics.go
// that carries registerSrc, and returns the root plus the file's path.
func metricsRegisteringTree(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "cmd", "spore")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	target := filepath.Join(dir, "metrics.go")
	if err := os.WriteFile(target, []byte(registerSrc), 0o644); err != nil {
		t.Fatalf("write %s: %v", target, err)
	}
	return root, target
}

// unreadableRegisteringTree builds the same tree, then replaces metrics.go with
// a broken symlink: an entry ReadDir lists and ReadFile cannot open.
//
// Permissions were tried first and did not work on this box -- an ACL deny and
// an exclusive share-mode open both left the file readable from the test
// process -- so the fixture is a symlink whose target does not exist. When the
// host refuses symlink creation the arm SKIPS with the reason, because a
// control that cannot build its fixture has measured nothing.
func unreadableRegisteringTree(t *testing.T) string {
	t.Helper()
	root, target := metricsRegisteringTree(t)
	if err := os.Remove(target); err != nil {
		t.Fatalf("remove %s: %v", target, err)
	}
	if err := os.Symlink(filepath.Join(root, "absent-target.go"), target); err != nil {
		t.Skipf("cannot create the unreadable fixture on this host (needs "+
			"symlink privilege): %v", err)
	}
	if _, err := os.ReadFile(target); err == nil {
		t.Skip("the symlink reads back on this host, so the fixture is not " +
			"unreadable and the arm would measure nothing")
	}
	return root
}

// preFixMetricsHandlers is the shipped predicate BEFORE this change: identical
// to the tree's function except that an unreadable file is skipped.
//
// It takes testing.TB so it can be driven from a plain test without a Fatalf
// path of its own; the pinned blob above is asserted to carry the same two
// lines, so the copy cannot drift into a story about code that never existed.
func preFixMetricsHandlers(t *testing.T, root string) []string {
	t.Helper()
	dir := filepath.Join(root, "cmd", "spore")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var hits []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") ||
			strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue // <-- the defect: a file never seen reads as "no handler"
		}
		if metricsRegistersInSource(t, e.Name(), b) {
			hits = append(hits, e.Name())
		}
	}
	return hits
}

// censusRefusal drives the census over root and returns the error it refused
// with, or nil when it answered.
//
// It calls the ERROR-RETURNING half directly rather than the t.Fatal wrapper: a
// failed subtest always reddens its parent, so there is no way to observe a
// t.Fatalf from the outside without the arm failing itself. The wrapper is a
// three-line adapter over this function, pinned by its own arm below.
func censusRefusal(t *testing.T, root string) error {
	t.Helper()
	_, err := metricsHandlersInDir(t, root)
	return err
}

// ---------------------------------------------------------------- guard ---

// TestAnUnreadableRegisteringFileIsNotAnEmptyOne is THE GUARD.
//
// It fails on the pre-change tree: there the predicate returns zero handlers
// and `metricsAreShipped` becomes false, so the roadmap's `metrics` item stays
// OPEN on a measurement that never happened -- and an operator who checks the
// tree finds the endpoint right where the census looked past it.
func TestAnUnreadableRegisteringFileIsNotAnEmptyOne(t *testing.T) {
	root := unreadableRegisteringTree(t)

	if err := censusRefusal(t, root); err == nil {
		t.Fatal("the metrics census ANSWERED for a package holding a .go entry it " +
			"could not read. A file it never opened was counted as one that does " +
			"not register the endpoint, so the roadmap item reads as open on a " +
			"measurement that never happened -- the absence-as-zero shape the " +
			"parse branch of the same function already refuses")
	}
}

// TestTheRefusalNamesTheFileItCouldNotRead pins the second half: a refusal that
// does not name the file leaves an operator with a red test and no target.
func TestTheRefusalNamesTheFileItCouldNotRead(t *testing.T) {
	root := unreadableRegisteringTree(t)

	err := censusRefusal(t, root)
	if err == nil {
		t.Fatal("the census answered instead of refusing, so this arm has no " +
			"message to check")
	}
	msg := err.Error()
	if !strings.Contains(msg, "metrics.go") {
		t.Fatalf("the refusal does not name the file it could not read, so an "+
			"operator gets a red test with no target: %q", msg)
	}
	if !strings.Contains(msg, "could not be read") {
		t.Fatalf("the refusal does not state that the file could not be READ, "+
			"as distinct from failing to parse: %q", msg)
	}
}

// -------------------------------------------------------------- controls ---

// TestAReadableRegistrationIsStillCounted keeps the fix from becoming "refuse
// everything": the ordinary tree must still be measured, not skipped.
func TestAReadableRegistrationIsStillCounted(t *testing.T) {
	root, _ := metricsRegisteringTree(t)

	got := metricsHandlersInSpore(t, root)
	if len(got) != 1 || got[0] != "metrics.go" {
		t.Fatalf("a package whose metrics.go plainly registers the endpoint was "+
			"reported as %v; a census that cannot name a handler it CAN read is "+
			"no census", got)
	}
	if err := censusRefusal(t, root); err != nil {
		t.Fatal("the census refused a package where every file is readable")
	}
}

// TestAnEmptyPackageIsStillAnHonestZero keeps the fix from turning a genuinely
// empty result into a failure: "probed, found nothing" is not "never probed".
func TestAnEmptyPackageIsStillAnHonestZero(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "cmd", "spore")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other.go"),
		[]byte("package main\n\nfunc helper() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := metricsHandlersInSpore(t, root)
	if len(got) != 0 {
		t.Fatalf("a package with no registration was reported as %v", got)
	}
	if err := censusRefusal(t, root); err != nil {
		t.Fatal("the census refused a package it could read completely and " +
			"simply found nothing in; an honest empty result is not an error")
	}
}

// TestTheRefusalHarnessCanReportBothVerdicts keeps censusRefusal honest.
//
// Without this, a helper that always returned nil (or always an error) would
// satisfy the guard's shape while measuring nothing.
func TestTheRefusalHarnessCanReportBothVerdicts(t *testing.T) {
	// ANSWERED: a tree the census can read completely. `t.TempDir()` alone is
	// NOT this case -- it has no cmd/spore, so the census correctly refuses on
	// the ReadDir and this arm's first draft failed against correct code.
	answered := t.TempDir()
	dir := filepath.Join(answered, "cmd", "spore")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plain.go"),
		[]byte("package main\n\nfunc helper() {}\n"), 0o644); err != nil {
		t.Fatalf("write plain.go: %v", err)
	}
	if err := censusRefusal(t, answered); err != nil {
		t.Fatalf("the helper reported a refusal for a tree it can read "+
			"completely, so the guard above is vacuous: %v", err)
	}

	// REFUSED: a root that does not exist, which the census must always fail on.
	refused := filepath.Join(t.TempDir(), "no-such-root")
	if err := censusRefusal(t, refused); err == nil {
		t.Fatal("the helper reported NO refusal for a root that does not " +
			"exist, which the census must always fail on -- the harness cannot " +
			"detect a failure, so the guard above is vacuous")
	}
}

// --------------------------------------------------------------- control ---

// TestThePreFixCensusSkippedTheUnreadableFile is the BY-VALUE control.
//
// It requires the pinned pre-fix behaviour to reproduce the defect: zero
// handlers, no refusal. A guard that also passes on the pre-fix tree measured
// nothing.
func TestThePreFixCensusSkippedTheUnreadableFile(t *testing.T) {
	root := unreadableRegisteringTree(t)

	// First prove the pinned blob is the pre-fix tree, rather than trusting the
	// sha: it must carry the blind continue and must NOT carry the refusal.
	out, err := exec.Command("git", "cat-file", "blob", metricsPreFixBlob).Output()
	if err != nil {
		t.Skipf("pinned blob %s is not readable (%v); the control cannot run",
			metricsPreFixBlob, err)
	}
	blob := string(out)
	if !strings.Contains(blob, metricsPreFixIdiom) {
		t.Fatalf("pinned blob %s does not carry the blind `continue`, so this "+
			"control would measure nothing", metricsPreFixBlob)
	}
	if strings.Contains(blob, metricsFixedSentence) {
		t.Fatalf("pinned blob %s already carries the refusal, so it is not the "+
			"pre-fix tree", metricsPreFixBlob)
	}

	if got := preFixMetricsHandlers(t, root); len(got) != 0 {
		t.Fatalf("the pre-fix census reported %v for a file it could not read; "+
			"this control is supposed to reproduce the silence, not a refusal", got)
	}

	// And the readable control on the same copy, so the zero above is the
	// unreadability and not the fixture.
	readableRoot, _ := metricsRegisteringTree(t)
	if got := preFixMetricsHandlers(t, readableRoot); len(got) != 1 {
		t.Fatalf("the pre-fix census missed a readable registration (%v), so "+
			"the zero above proves nothing about unreadable files", got)
	}
}
