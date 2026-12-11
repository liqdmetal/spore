package main

// THE GAP. `msg recv-e2 -out-dir` exists to write DECRYPTED PLAINTEXT to disk --
// it is the one surface whose entire purpose is to be where plaintext goes. And
// until this change that plaintext had NO RETENTION AT ALL while everything
// around it was bounded:
//
//   * the on-chain copy is erased by -auto-burn (default true), so the chain
//     slot is spent immediately;
//   * messages.log is AEAD-sealed AND trimmed on the reap cadence under
//     mailbox.DefaultLogTTL (bar 4's other half, closed earlier);
//   * the receipts ledger got Prune in cf29c40;
//
// and the saved body sat there for ever. Bar 4 of ROADMAP-PRODUCTION.md asks the
// data-at-rest story to match the data-on-chain story, so a decrypted body that
// outlives the on-chain copy indefinitely is precisely the mismatch that bar is
// about -- and it was never even stated to the operator.
//
// MEASURED 2026-12-11 on the pre-fix tree: `newRecvE2Flagset()` exposes no
// retention flag of any kind (no -out-dir-ttl; the string "ttl" appears only on
// -ttl/-ack-ttl/-session-ttl, none of which touch -out-dir), the write site
// (e2ingest.go:409) is a bare os.WriteFile with no accompanying sweep, and the
// only recurring tick in the receive loop (e2cmd.go:1097, `case <-gapTick.C:`)
// did retries, gap re-reporting and settlement notices -- nothing that looked at
// the output directory.
//
// WHAT THIS PIN DOES NOT CLAIM. It does not claim plaintext should expire by
// default. -out-dir is the mode an operator picks IN ORDER TO KEEP copies, so
// expiring their saved bodies without being asked would be a worse defect than
// the one being fixed. The default stays 0 = keep for ever, and the fix is that
// the window is now (a) selectable and (b) stated in the flag's own help text
// instead of being silently infinite.
//
// WHY THE ARMS ARE SHAPED THIS WAY. Arm 1 drives only the shipped FlagSet, which
// exists on the pre-change tree, so it compiles there and fails there for the
// right reason. The behaviour arms name trimOutDirBodies, which the repair
// introduces; that is acceptable ONLY because a by-value control (arm 7) reads
// the pre-fix blob and proves the behaviour is absent there -- the absence IS the
// defect, so a control that says "this did not exist" is the strongest form
// available. Every arm that could be vacuous has a same-direction partner.

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// preFixOutDirBlob is cmd/spore/e2outdir.go at 549d2d0, the commit before this
// change, so the absence control reads the tree as it actually was.
const preFixOutDirBlob = "b6a94de778eea7f61627fb6b325bed8c6034b3bd"

// flagNamesOf lists the flags a FlagSet declares, for failure messages that
// have to show what IS there when the expected one is missing. A pin that says
// only "flag absent" leaves the reader guessing whether the surface exists.
func flagNamesOf(fs *flag.FlagSet) []string {
	var names []string
	fs.VisitAll(func(f *flag.Flag) { names = append(names, "-"+f.Name) })
	return names
}

// TestTheRecvFlagsurfaceExposesAnOutDirRetentionWindow drives only the shipped
// flag surface. A retention window that cannot be set is a window that does not
// exist, whatever the code behind it does.
func TestTheRecvFlagsurfaceExposesAnOutDirRetentionWindow(t *testing.T) {
	fs, _ := newRecvE2Flagset()

	f := fs.Lookup("out-dir-ttl")
	if f == nil {
		t.Fatalf("recv-e2 exposes no -out-dir-ttl: a plaintext directory with no "+
			"retention window is the data-at-rest mismatch bar 4 is about. Flags "+
			"present: %s", strings.Join(flagNamesOf(fs), ", "))
	}

	// The default must be "keep". Expiring an operator's saved copies by default
	// is a worse defect than the unbounded window, because -out-dir is the mode
	// they chose in order to keep them.
	if got := f.Value.String(); got != "0" && got != "0s" {
		t.Fatalf("-out-dir-ttl defaults to %q, but it must default to 0 (keep for "+
			"ever): this mode exists to keep copies, so expiry must be opt-in", got)
	}

	// And the help text must SAY that, because the original defect was not the
	// window but the silence about it.
	usage := strings.ToLower(f.Usage)
	if !strings.Contains(usage, "keep") && !strings.Contains(usage, "for ever") &&
		!strings.Contains(usage, "no retention") {
		t.Fatalf("-out-dir-ttl help text does not state that 0 keeps the bodies "+
			"for ever, so the default is silent about being unbounded again: %q",
			f.Usage)
	}
}

// TestAnOldBodyIsRemovedAndAFreshOneIsKept is the plain behaviour arm: strictly
// older than the cutoff goes, at-or-after stays. The strict-inequality rule is
// deliberate -- it matches maildb.Purge and receipts.Prune, so "exactly at the
// cutoff" is kept rather than deleted.
func TestAnOldBodyIsRemovedAndAFreshOneIsKept(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old.msg")
	fresh := filepath.Join(dir, "fresh.msg")
	if err := os.WriteFile(old, []byte("OLD-PLAINTEXT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fresh, []byte("FRESH-PLAINTEXT"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	past := now.Add(-48 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}

	res, err := trimOutDirBodies(dir, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	if _, statErr := os.Stat(old); !os.IsNotExist(statErr) {
		t.Fatalf("the body older than the window must be removed, but it is still "+
			"on disk (stat err %v); res=%+v", statErr, res)
	}
	if _, statErr := os.Stat(fresh); statErr != nil {
		t.Fatalf("the body inside the window must be kept, but it is gone: %v "+
			"(res=%+v)", statErr, res)
	}
	if res.Removed != 1 || res.Kept != 1 || res.Existed != 2 {
		t.Fatalf("result does not describe the pass it made: want Existed=2 "+
			"Removed=1 Kept=1, got %+v", res)
	}
}

// TestExactlyAtTheCutoffIsKept pins the strict inequality. Using Before() rather
// than !After() is the difference between "the window is 24h" and "the window is
// 24h minus a nanosecond", and a deletion rule should not be off by a nanosecond
// because of a comparison operator.
func TestExactlyAtTheCutoffIsKept(t *testing.T) {
	dir := t.TempDir()
	cutoff := time.Now()
	exact := filepath.Join(dir, "exact.msg")
	if err := os.WriteFile(exact, []byte("EDGE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(exact, cutoff, cutoff); err != nil {
		t.Fatal(err)
	}

	res, err := trimOutDirBodies(dir, cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if res.Removed != 0 {
		t.Fatalf("a body whose mtime is EXACTLY the cutoff must be kept (strictly "+
			"older is the rule, matching maildb.Purge and receipts.Prune), but %d "+
			"were removed: %+v", res.Removed, res)
	}
	if _, statErr := os.Stat(exact); statErr != nil {
		t.Fatalf("the boundary body is gone: %v", statErr)
	}
}

// TestOnlySavedBodiesAreTouched is the containment arm. A retention pass over a
// plaintext directory must not become a generic deleter: an operator's README, a
// .gitignore, or an unrelated saved attachment has no business being removed by
// a sweep whose job is *.msg bodies.
func TestOnlySavedBodiesAreTouched(t *testing.T) {
	dir := t.TempDir()
	keep := map[string]string{
		"README.txt":   "operator notes",
		"notes.md":     "# notes",
		"payload.json": `{"not":"a body"}`,
	}
	for name, content := range keep {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-100 * 24 * time.Hour)
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	oldBody := filepath.Join(dir, "gone.msg")
	if err := os.WriteFile(oldBody, []byte("OLD"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-100 * 24 * time.Hour)
	if err := os.Chtimes(oldBody, old, old); err != nil {
		t.Fatal(err)
	}

	res, err := trimOutDirBodies(dir, time.Now().Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	for name := range keep {
		if _, statErr := os.Stat(filepath.Join(dir, name)); statErr != nil {
			t.Fatalf("%s was removed, but the sweep must only touch *.msg bodies: %v",
				name, statErr)
		}
	}
	if _, statErr := os.Stat(oldBody); !os.IsNotExist(statErr) {
		t.Fatalf("the old *.msg body was NOT removed (stat err %v), so this arm is "+
			"passing on a sweep that did nothing", statErr)
	}
	// The population must count bodies only, never the directory's other files.
	if res.Existed != 1 {
		t.Fatalf("Existed counts every file in the directory instead of the *.msg "+
			"bodies it considered: want 1, got %d (%+v)", res.Existed, res)
	}
}

// TestAnEmptyPassSaysItLookedAtNothing is the anti-vacuity arm at the result
// level: a pass over an empty directory reports 0/0, which is "nothing was here",
// NOT the same fact as "12 were checked and all kept". The receipts prune had to
// learn this; the result struct carries it so no caller has to guess.
func TestAnEmptyPassSaysItLookedAtNothing(t *testing.T) {
	res, err := trimOutDirBodies(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.Existed != 0 || res.Removed != 0 || res.Kept != 0 || res.Unreadable != 0 {
		t.Fatalf("an empty directory must report a zero pass, got %+v", res)
	}
}

// TestAMissingDirectoryIsAnErrorNotAnEmptyPass is the same defect one level up:
// a directory that cannot be read is a BROKEN pass, and a caller that rendered it
// as "0 removed" would be reporting a tool failure as a clean result.
func TestAMissingDirectoryIsAnErrorNotAnEmptyPass(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	res, err := trimOutDirBodies(missing, time.Now())
	if err == nil {
		t.Fatalf("a missing directory must return an error, not a clean pass "+
			"(got res=%+v). Reporting 0 removed against a directory that was never "+
			"read is a broken tool read as empty data", res)
	}
}

// TestControlThePreFixTreeHadNoRetentionAtAll reads the pre-change blob by value
// and asserts the absence that IS the defect. This is the control the behaviour
// arms cannot be without: trimOutDirBodies did not exist there, so proving it
// absent is proving the gap was real.
func TestControlThePreFixTreeHadNoRetentionAtAll(t *testing.T) {
	blob := gitBlob(t, preFixOutDirBlob)

	// Premise: the blob must be the real pre-fix file, not an empty read.
	if !strings.Contains(blob, "func bodyFileName") {
		t.Fatalf("control blob %s is not the e2outdir.go it claims to be (no "+
			"bodyFileName), so this control proves nothing", preFixOutDirBlob)
	}

	for _, gone := range []string{"trimOutDirBodies", "trimOutDir", "ModTime"} {
		if strings.Contains(blob, gone) {
			t.Fatalf("control blob already contains %q, so the pre-fix tree DID "+
				"have retention and the defect this pin fixes did not exist: %s",
				gone, preFixOutDirBlob)
		}
	}

	// And the flag surface: the pre-fix recv-e2 flags had no window to set.
	src2 := gitBlob(t, "696b6577f7b893b746f70c5c891e8652e134e327")
	if !strings.Contains(src2, `fs.String("out-dir"`) {
		t.Fatalf("control blob is not the pre-fix e2cmd.go (no -out-dir flag)")
	}
	if strings.Contains(src2, "out-dir-ttl") {
		t.Fatalf("the pre-fix recv-e2 flagsurface already declared -out-dir-ttl, " +
			"so this pin is not measuring a change")
	}
}
