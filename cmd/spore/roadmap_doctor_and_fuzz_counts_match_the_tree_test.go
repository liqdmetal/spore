package main

// §10 states TWO MORE COUNTS nobody read: how many checks `spore doctor`
// holds and how many test files cover it, plus how many fuzz targets the tree
// tracks. The paragraph said 4 / 4 / 20; the tree holds 6 / 8 / 24.
//
// MEASURED 2026-12-14 at ce9fc68c, the §10 bullet read:
//
//     done: **`spore doctor`** (`main.go` dispatches `case "doctor"`, `doctorcmd.go`
//     holds 4 checks, 4 test files), ... **fuzz targets**
//     (20 `func Fuzz` targets tracked), and **Tor/proxy support** ...
//
// What the tree measures:
//
//     doctor check names   cmd/spore/doctorcmd.go, `doctorCheck{Name: "..."}`
//                          distinct names: config, data-dir, identity,
//                          key-files, listen, listen-port          == 6
//     doctor test files    cmd/spore/doctor*_test.go               == 8
//     fuzz targets         `^func Fuzz` declarations, tracked .go  == 24
//
// WHY THIS IS NOT COSMETIC. The sentence is the one that certifies the doctor
// is done: it tells a reader how much of the doctor is exercised by tests.
// "4 checks, 4 test files" understates both the surface and its coverage, and
// the existing guard beside it (fuzzTargetsAreShipped) is a FLOOR --
// countFuzzTargets(t) >= 10 -- so dropping 14 fuzz targets would leave that
// guard green exactly as a full tree. A floor is not a population.
//
// WHAT THIS PINS
//   1. the stated check-name count equals the DISTINCT `doctorCheck{Name: ...}`
//      names in cmd/spore/doctorcmd.go;
//   2. the stated test-file count equals the cmd/spore/doctor*_test.go files;
//   3. the stated fuzz-target count equals the `^func Fuzz` declarations in
//      the tree (the same 24 `git grep '^func Fuzz'` reports);
//   4. anti-vacuity: each census must find more than zero, and the fuzz counter
//      must change when a declaration is added to a temp tree;
//   5. the by-value control on pre-fix blob ce9fc68c reads 4 / 4 / 20 and
//      requires those figures to disagree with this tree -- so the defect is
//      recorded as measured, not as a story.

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
const doctorFuzzPreFixBlob = "ce9fc68c302089becbf7e82942b4f5cf2e558edf"

var (
	doctorChecksRe = regexp.MustCompile(`holds ([0-9]+) checks?(?: names)?, ([0-9]+) test files`)
	fuzzStatedRe   = regexp.MustCompile("([0-9]+) `func Fuzz` targets tracked")
	doctorNameRe   = regexp.MustCompile(`doctorCheck\{Name:\s*"([a-z][a-z-]*)"`)
	fuzzDeclRe     = regexp.MustCompile(`(?m)^func Fuzz`)
)

// doctorAndFuzzCounts parses the three figures out of a roadmap text. ok is
// false when any figure is absent, so a reworded sentence fails loudly instead
// of comparing against zero.
func doctorAndFuzzCounts(doc string) (checks, files, fuzz int, ok bool) {
	c := doctorChecksRe.FindStringSubmatch(doc)
	f := fuzzStatedRe.FindStringSubmatch(doc)
	if c == nil || f == nil {
		return 0, 0, 0, false
	}
	checks, _ = strconv.Atoi(c[1])
	files, _ = strconv.Atoi(c[2])
	fuzz, _ = strconv.Atoi(f[1])
	return checks, files, fuzz, true
}

// doctorCheckNames returns the DISTINCT check names registered in
// cmd/spore/doctorcmd.go. Distinct, not occurrences: one name is emitted from
// several branches (identity has five failure sites), and the document claims
// names, not call sites.
func doctorCheckNames(t *testing.T, root string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "cmd", "spore", "doctorcmd.go"))
	if err != nil {
		t.Fatalf("read doctorcmd.go: %v", err)
	}
	seen := map[string]bool{}
	var names []string
	for _, m := range doctorNameRe.FindAllStringSubmatch(string(b), -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			names = append(names, m[1])
		}
	}
	return names
}

// doctorTestFiles counts cmd/spore/doctor*_test.go in the tree.
func doctorTestFiles(t *testing.T, root string) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, "cmd", "spore"))
	if err != nil {
		t.Fatalf("readdir cmd/spore: %v", err)
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "doctor") && strings.HasSuffix(name, "_test.go") {
			n++
		}
	}
	return n
}

// countFuzzDecls counts `^func Fuzz` DECLARATIONS in .go files under root.
// This is deliberately not countFuzzTargets: that helper does
// strings.Count(body, "func Fuzz"), which also counts the phrase inside
// comments and string literals (4 such hits at this HEAD) and so reports 28
// where the tree declares 24. The document states 24, so the pin must read
// declarations, not substrings.
func countFuzzDecls(t *testing.T, root string) int {
	t.Helper()
	skip := map[string]bool{".git": true, "vendor": true, "target": true,
		"testdata": true, "node_modules": true}
	n := 0
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if skip[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n += len(fuzzDeclRe.FindAll(b, -1))
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return n
}

func TestTheDoctorAndFuzzFiguresAreTheTreeCounts(t *testing.T) {
	doc := readRepoFile(t, "ROADMAP-PRODUCTION.md")
	checks, files, fuzz, ok := doctorAndFuzzCounts(doc)
	if !ok {
		t.Fatalf("ROADMAP-PRODUCTION.md no longer states the doctor check-name / " +
			"test-file / fuzz-target figures; a count that cannot be parsed is not " +
			"a count this test can hold to the tree")
	}
	root := filepath.Dir(roadmapPath(t))

	names := doctorCheckNames(t, root)
	if len(names) == 0 {
		t.Fatal("the doctor check-name census found 0 names -- a census that finds " +
			"nothing is broken, not empty data")
	}
	if len(names) != checks {
		t.Errorf("§10 states %d doctor check names; doctorcmd.go registers %d "+
			"distinct names %v", checks, len(names), names)
	}

	tf := doctorTestFiles(t, root)
	if tf == 0 {
		t.Fatal("the doctor test-file census found 0 files")
	}
	if tf != files {
		t.Errorf("§10 states %d doctor test files; cmd/spore holds %d doctor*_test.go",
			files, tf)
	}

	n := countFuzzDecls(t, root)
	if n == 0 {
		t.Fatal("the fuzz-declaration census found 0 `func Fuzz` declarations")
	}
	if n != fuzz {
		t.Errorf("§10 states %d `func Fuzz` targets tracked; the tree declares %d",
			fuzz, n)
	}
}

func TestTheDoctorFuzzCensusSeesADifference(t *testing.T) {
	// ANTI-VACUITY. Each counter must be able to return a different number
	// when the tree differs: a temp tree with one declaration must count 1.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := "package pkg\nfunc FuzzOne(f *testing.F) {\n}\n" +
		"// func FuzzInAComment must not be counted\n" +
		"var s = \"func FuzzInAString must not be counted\"\n"
	if err := os.WriteFile(filepath.Join(dir, "pkg", "fuzz_test.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := countFuzzDecls(t, dir); got != 1 {
		t.Fatalf("a temp tree with one `^func Fuzz` declaration (and two decoys in "+
			"a comment and a string) should count 1, got %d", got)
	}
}

func TestControlThePreFixBlobStatesTheStaleDoctorAndFuzzCounts(t *testing.T) {
	pre := readBlob(t, doctorFuzzPreFixBlob)
	checks, files, fuzz, ok := doctorAndFuzzCounts(pre)
	if !ok {
		t.Fatal("the pre-fix blob carries no doctor/fuzz figures; the control is " +
			"reading the wrong text")
	}
	if checks != 4 {
		t.Errorf("the pre-fix blob states %d doctor check names, not the 4 this "+
			"fix replaced; the control measures nothing", checks)
	}
	if files != 4 {
		t.Errorf("the pre-fix blob states %d doctor test files, not 4", files)
	}
	if fuzz != 20 {
		t.Errorf("the pre-fix blob states %d fuzz targets, not 20", fuzz)
	}
	// And the stale figures must NOT already equal what this tree measures.
	root := filepath.Dir(roadmapPath(t))
	if got := len(doctorCheckNames(t, root)); got == checks {
		t.Errorf("the pre-fix doctor figure (%d) already equals the measured count "+
			"(%d); the control cannot tell the defect from the fix", checks, got)
	}
	if got := doctorTestFiles(t, root); got == files {
		t.Errorf("the pre-fix test-file figure (%d) already equals the measured "+
			"count (%d)", files, got)
	}
	if got := countFuzzDecls(t, root); got == fuzz {
		t.Errorf("the pre-fix fuzz figure (%d) already equals the measured count "+
			"(%d)", fuzz, got)
	}
}
