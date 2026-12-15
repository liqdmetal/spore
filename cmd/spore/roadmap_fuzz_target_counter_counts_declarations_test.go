package main

// countFuzzTargets counted the PHRASE `func Fuzz`, not the DECLARATION.
//
// MEASURED 2026-12-15 at 14f5a2f: strings.Count(body, "func Fuzz") reported
// **42** in the spore tree while the tree declares **24** `^func Fuzz` targets.
// The 18 extra hits are comments and string literals -- among them the pins
// that quote the phrase to describe this very defect -- so the census counted
// its own prose.
//
// WHY IT MATTERS: fuzzTargetsAreShipped() is a FLOOR (>= 10) over that number,
// and the `fuzz targets` open-item predicate in the roadmap pin reads it. A
// counter that inflates by quoting itself is a sample, not a population: the
// floor could be met by the text of a test that discusses fuzz targets, with
// no fuzz target in the tree at all.
//
// WHAT IS PINNED HERE
//   1. countFuzzTargets equals the number of top-level `func Fuzz...`
//      FuncDecls counted independently with go/ast over the same tree;
//   2. anti-vacuity: the counter is > 0, and adding decoy comments and strings
//      that contain the phrase does NOT move it (the pre-fix counter moved);
//   3. by-value control on the pre-fix blob b3d76bab: it still counts with
//      strings.Count, and that count on this tree disagrees with the
//      declaration count -- so the defect is recorded as measured.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// : the whole pre-fix file, pinned by object id.
const fuzzCounterPreFixBlob = "b3d76badd6a0356a4f06d2a4eb669b2f82c9dafd"

var fuzzDeclAstRe = regexp.MustCompile(`(?m)^func Fuzz`)

// astFuzzDecls counts top-level func declarations whose name starts with Fuzz,
// using go/ast -- a reader that cannot see comments or string literals at all.
func astFuzzDecls(t *testing.T, root string) int {
	t.Helper()
	skip := map[string]bool{".git": true, "vendor": true, "target": true}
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
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, p, src, 0)
		if err != nil {
			return nil // a file that does not parse declares nothing we can count
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && strings.HasPrefix(fd.Name.Name, "Fuzz") {
				n++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return n
}

func TestTheFuzzCounterCountsDeclarationsNotThePhrase(t *testing.T) {
	root := filepath.Dir(roadmapPath(t))
	got := countFuzzTargets(t)
	want := astFuzzDecls(t, root)
	if want == 0 {
		t.Fatal("the go/ast census found 0 fuzz declarations -- a census that finds " +
			"nothing is broken, not empty data")
	}
	if got != want {
		t.Fatalf("countFuzzTargets reports %d; the tree declares %d `func Fuzz...` "+
			"functions (go/ast)", got, want)
	}
	// The phrase still appears more often than the declarations, so a substring
	// counter cannot pass this arm by coincidence.
	phrase := 0
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if info.Name() == ".git" || info.Name() == "vendor" || info.Name() == "target" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		phrase += strings.Count(string(b), "func Fuzz")
		return nil
	})
	if phrase <= want {
		t.Fatalf("the phrase `func Fuzz` occurs %d times but there are %d declarations; "+
			"this arm cannot tell a substring counter from a declaration counter on "+
			"this tree", phrase, want)
	}
}

func TestTheFuzzCounterIgnoresDecoysInATempTree(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	real := "package pkg\nfunc FuzzOne(f *testing.F) {}\n"
	decoy := "package pkg\n// func FuzzInAComment\nvar s = \"func FuzzInAString\"\n" +
		"// func FuzzAgain\nvar t = `func FuzzInRaw`\n"
	if err := os.WriteFile(filepath.Join(dir, "pkg", "a_test.go"), []byte(real), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pkg", "b_test.go"), []byte(decoy), 0o644); err != nil {
		t.Fatal(err)
	}
	// countFuzzTargets walks from roadmapPath's dir, so drive the same
	// declaration regex over the temp tree rather than the live repo.
	n := 0
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		n += len(fuzzTargetDeclRe.FindAll(b, -1))
		return nil
	})
	if n != 1 {
		t.Fatalf("a temp tree with one declaration and five decoys should count 1, got %d", n)
	}
	if astFuzzDecls(t, dir) != 1 {
		t.Fatalf("the go/ast reader disagrees on the temp tree")
	}
}

func TestControlThePreFixFuzzCounterCountedThePhrase(t *testing.T) {
	pre := readBlob(t, fuzzCounterPreFixBlob)
	if !strings.Contains(pre, `strings.Count(string(b), "func Fuzz")`) {
		t.Fatal("the pre-fix blob no longer counts with strings.Count -- the control " +
			"is reading the wrong text")
	}
	if strings.Contains(pre, "regexp.MustCompile(`(?m)^func Fuzz`)") {
		t.Fatal("the pre-fix blob already matches declarations; the control measures nothing")
	}
	// By value: the pre-fix counting method over this tree disagrees with the
	// declaration count.
	root := filepath.Dir(roadmapPath(t))
	preCount := 0
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		preCount += strings.Count(string(b), "func Fuzz")
		return nil
	})
	decls := countFuzzTargets(t)
	if preCount == decls {
		t.Fatalf("the pre-fix method and the declaration count agree on this tree (%d); "+
			"the control cannot tell the defect from the fix", decls)
	}
	if preCount < decls {
		t.Fatalf("the pre-fix method counted %d, fewer than the %d declarations -- "+
			"unexpected direction; check the control", preCount, decls)
	}
}
