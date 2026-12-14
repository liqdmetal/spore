package main

// §10 says "All suites green" and then states THREE COUNTS. The counts were the
// tree at the audit commit and nothing read them again.
//
// MEASURED 2026-12-14 at 8cf9081, the §10 bullet read:
//
//	All suites green (Go 20 pkgs, Rust 14 tests, Solana program 9 tests).
//
// What the tree measures:
//
//	Go packages                     60   (go list ./... == 60; walk == 60)
//	  ...of them carrying tests     56
//	Rust tests, tools/iroh-carrier   8   (#[test] + #[tokio::test] attrs)
//	Solana program tests             9   (solana-program/tests/mailbox_test.rs)
//
// So the parenthesis stated 20 Go packages where there are 60, and 14 Rust
// tests where there are 8. The Solana count was right.
//
// WHY THIS IS NOT COSMETIC. "All suites green (Go 20 pkgs, Rust 14 tests, ...)"
// is the sentence a reader uses to decide how much of the repo the green
// claim covers. A reader budgeting a re-run against "20 pkgs" runs a fifth of
// the tree and believes it is all of it. The same file already had a bar-1
// count that was files-for-sites and a bar-5 enumeration that lost an item;
// this is the same shape one sentence away, in the sentence that certifies
// the suites.
//
// The numbers were TRUE when written (79fb246, the audit commit): measured
// there, the tree held 23 Go package dirs (20 with tests) and one Rust crate
// (solana-program, 9 tests). "Rust 14 tests" matched neither that tree nor
// this one; the Rust crate the count now names arrived later, in 083ddd7.
//
// WHAT THIS PINS
// --------------
//  1. the Go package count the sentence states equals the directories holding
//     Go files, measured from the tree;
//  2. the "N of them carrying tests" figure equals the directories holding
//     _test.go files;
//  3. the Rust test count equals the test attributes in the crate the
//     sentence NAMES, and that crate exists;
//  4. the Solana test count equals the attributes under solana-program;
//  5. anti-vacuity: a census that found no packages or no tests fails here
//     rather than passing over a zero.
//
// THE CONTROL IS BY VALUE on pre-fix blob c643729b, the roadmap before this
// fix. The same parsers run over it and must read 20 and 14 -- the stale
// figures -- so the defect is recorded as measured rather than as a story. A
// control that only asserted "the old text says Go 20" would pass on a
// document that says it twice and is wrong twice.

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

//: The roadmap as it stood before this fix. Literal object id, never a
//: revision expression, so the control keeps reading the same bytes.
const suitesPreFixBlob = "c643729bc189702537f4da927bac90aa3b7367de"

var (
	suitesGoPkgsRe   = regexp.MustCompile(`Go ([0-9]+) pkgs`)
	suitesGoTestsRe  = regexp.MustCompile(`([0-9]+) of them carrying tests`)
	suitesRustRe     = regexp.MustCompile("Rust ([0-9]+) tests in `([^`]+)`")
	suitesRustLooseRe = regexp.MustCompile(`Rust ([0-9]+) tests`)
	suitesSolanaRe   = regexp.MustCompile(`Solana program ([0-9]+) tests`)
	rustTestAttrRe   = regexp.MustCompile(`(?m)^\s*#\[(tokio::)?test\]`)
)

// suitesSentence returns the "All suites green (...)" sentence from a roadmap
// text, or "" when the document no longer carries it.
func suitesSentence(doc string) string {
	for _, line := range strings.Split(doc, "\n") {
		if i := strings.Index(line, "All suites green"); i >= 0 {
			rest := line[i:]
			if j := strings.Index(rest, ")."); j >= 0 {
				return rest[:j+1]
			}
			return rest
		}
	}
	return ""
}

// suitesCounts parses the three stated counts out of a sentence. ok is false
// when any figure is absent, so a reworded sentence fails loudly instead of
// comparing against zero.
func suitesCounts(sentence string) (goPkgs, goTests, rustTests, solana int, crate string, ok bool) {
	g := suitesGoPkgsRe.FindStringSubmatch(sentence)
	t := suitesGoTestsRe.FindStringSubmatch(sentence)
	r := suitesRustRe.FindStringSubmatch(sentence)
	s := suitesSolanaRe.FindStringSubmatch(sentence)
	if g == nil || t == nil || r == nil || s == nil {
		return 0, 0, 0, 0, "", false
	}
	goPkgs, _ = strconv.Atoi(g[1])
	goTests, _ = strconv.Atoi(t[1])
	rustTests, _ = strconv.Atoi(r[1])
	solana, _ = strconv.Atoi(s[1])
	return goPkgs, goTests, rustTests, solana, r[2], true
}

// suitesGoDirs walks the repo and returns the directories that hold Go files,
// plus the subset that hold a _test.go. It skips what `go list ./...` skips
// (.git, vendor, testdata, node_modules) so the two agree.
func suitesGoDirs(t *testing.T, root string) (all []string, withTests []string) {
	t.Helper()
	skip := map[string]bool{".git": true, "vendor": true, "testdata": true,
		"node_modules": true, "target": true}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return nil
		}
		if skip[info.Name()] {
			return filepath.SkipDir
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		hasGo, hasTest := false, false
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasSuffix(name, ".go") {
				hasGo = true
				if strings.HasSuffix(name, "_test.go") {
					hasTest = true
				}
			}
		}
		if hasGo {
			rel, _ := filepath.Rel(root, path)
			all = append(all, rel)
			if hasTest {
				withTests = append(withTests, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return all, withTests
}

// suitesRustTests counts test attributes in the crate dir the sentence names.
func suitesRustTests(t *testing.T, root, crate string) int {
	t.Helper()
	dir := filepath.Join(root, crate)
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		t.Fatalf("the crate the sentence names, %q, is not a directory under %s; "+
			"the Rust count would be measured over nothing", crate, root)
	}
	n := 0
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if info.Name() == "target" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".rs") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		n += len(rustTestAttrRe.FindAll(b, -1))
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return n
}

func TestTheSuitesGreenLineStatesCountsTheTreeHolds(t *testing.T) {
	root := filepath.Dir(roadmapPath(t))
	doc := roadmapProductionDoc(t)
	sentence := suitesSentence(doc)
	if sentence == "" {
		t.Fatal("the §10 bullet no longer carries an \"All suites green\" sentence; " +
			"this pin would measure nothing")
	}
	goPkgs, goTests, rustTests, solana, crate, ok := suitesCounts(sentence)
	if !ok {
		t.Fatalf("could not parse the three counts out of %q", sentence)
	}

	all, withTests := suitesGoDirs(t, root)
	if len(all) == 0 || len(withTests) == 0 {
		t.Fatal("the Go census found no packages; a census that finds nothing is " +
			"a broken census, not a green one")
	}
	if goPkgs != len(all) {
		t.Errorf("§10 states %d Go packages; the tree holds %d", goPkgs, len(all))
	}
	if goTests != len(withTests) {
		t.Errorf("§10 states %d packages carrying tests; %d do", goTests, len(withTests))
	}
	if goTests > goPkgs {
		t.Errorf("§10 states more test-carrying packages (%d) than packages (%d)",
			goTests, goPkgs)
	}
	if crate == "" {
		t.Error("§10 no longer names the crate the Rust count is measured over")
	} else if got := suitesRustTests(t, root, crate); got != rustTests {
		t.Errorf("§10 states %d Rust tests in %s; the crate holds %d",
			rustTests, crate, got)
	}
	if got := suitesRustTests(t, root, "solana-program"); got != solana {
		t.Errorf("§10 states %d Solana program tests; the crate holds %d", solana, got)
	}
}

func TestTheSuitesCensusSeesADifference(t *testing.T) {
	// ANTI-VACUITY. The census must be able to return a different number when
	// the tree differs. Build a temp tree with one Go package and one Rust
	// test and require the counters to report exactly that.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main_test.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "crate", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "crate", "src", "lib.rs"),
		[]byte("#[test]\nfn a() {}\n#[tokio::test]\nasync fn b() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	all, withTests := suitesGoDirs(t, dir)
	if len(all) != 1 || len(withTests) != 1 {
		t.Fatalf("one Go package with a test should count 1/1, got %d/%d", len(all), len(withTests))
	}
	if n := suitesRustTests(t, dir, "crate"); n != 2 {
		t.Fatalf("two test attributes should count 2, got %d", n)
	}
}

func TestControlThePreFixBlobStatesTheStaleCounts(t *testing.T) {
	pre := readBlob(t, suitesPreFixBlob)
	sentence := suitesSentence(pre)
	if sentence == "" {
		t.Fatal("the pre-fix blob carries no \"All suites green\" sentence; " +
			"the control is reading the wrong text")
	}
	// The pre-fix sentence carried NO "of them carrying tests" figure at all,
	// so suitesCounts' strict four-way parse cannot be used here: that absence
	// is part of the defect, not a parse failure. Read the three figures the
	// pre-fix text actually states.
	g := suitesGoPkgsRe.FindStringSubmatch(sentence)
	r := suitesRustLooseRe.FindStringSubmatch(sentence)
	s := suitesSolanaRe.FindStringSubmatch(sentence)
	if g == nil || r == nil || s == nil {
		t.Fatalf("the pre-fix sentence no longer carries the three counts this "+
			"control reads: %q", sentence)
	}
	goPkgs, _ := strconv.Atoi(g[1])
	rustTests, _ := strconv.Atoi(r[1])
	solana, _ := strconv.Atoi(s[1])
	if goPkgs != 20 {
		t.Errorf("the pre-fix blob states %d Go packages, not the 20 this fix "+
			"replaced; the control measures nothing", goPkgs)
	}
	if rustTests != 14 {
		t.Errorf("the pre-fix blob states %d Rust tests, not 14", rustTests)
	}
	if suitesGoTestsRe.MatchString(sentence) {
		t.Errorf("the pre-fix sentence already states a test-carrying figure; " +
			"the control is reading the fixed text")
	}
	// And the stale figures must NOT already match what this tree measures.
	root := filepath.Dir(roadmapPath(t))
	all, _ := suitesGoDirs(t, root)
	if goPkgs == len(all) {
		t.Errorf("the pre-fix figure (%d) already equals the measured count (%d); "+
			"the control cannot tell the defect from the fix", goPkgs, len(all))
	}
	// The Solana figure was the one that was right, on both trees.
	if got := suitesRustTests(t, root, "solana-program"); got != solana {
		t.Errorf("the pre-fix Solana figure (%d) does not match this tree (%d); "+
			"the control should see that count unchanged", solana, got)
	}
}
