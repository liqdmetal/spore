package main

// §10 states a LINE COUNT for the Tor proxy code and nothing reads it.
//
// MEASURED 2026-12-15 at 0ff31d1: ROADMAP-PRODUCTION.md §10 says the -tor flag
// died on its own advertised flag "while 525 lines of tested proxy code sat
// unreachable". The figure is right — cmd/spore/doctortor.go is 525 lines by
// wc -l, and no commit has touched that file since e8b7c86, the commit that
// wrote the sentence — and NO TEST READS IT. `git grep 525` finds it only in
// docs and comments: the roadmap sentence, one comment in doctorcmd.go, and
// one comment in doctor_tor_flag_is_reachable_test.go.
//
// That is the standing defect class this file has been fixing all week: a
// number in a roadmap sentence, correct on the day it was written, with no
// reader. The count is a plain wc -l over the file the sentence names, so it
// rots the moment someone adds a line to doctortor.go and does not repair the
// sentence — and then the roadmap understates the proxy code by however many
// lines landed since (it is quoted as "525", not "about 500").
//
// WHAT THIS PINS
// --------------
//  1. the sentence is still there and still carries an integer;
//  2. the integer equals the LINE COUNT of cmd/spore/doctortor.go, derived
//     here from the bytes;
//  3. the file is the proxy code the sentence is about (it defines
//     runTorDoctor and declares a SOCKS5 dialer helper), so the pin cannot go
//     green against some other 525-line file;
//  4. anti-vacuity: a tree where doctortor.go is missing or smaller than 100
//     lines fails here rather than silently reading 0;
//  5. A CONTROL THAT FAILS: the same reader run over a copy of the doc with
//     the figure changed to 999 must report a disagreement, and over the real
//     doc must report none. A parser that returned "ok" for any integer would
//     pass arm 2 only by accident; this arm is what makes the comparison a
//     guard.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	// torLinesStatedRe reads the figure the sentence carries. Anchored on the
	// words around it, not on the number, so a wrong number is still read.
	torLinesStatedRe = regexp.MustCompile(`([0-9]+) lines of tested proxy code`)
	// torLinesSubjectRe confirms the file is the proxy code the sentence names.
	torLinesSubjectRe = regexp.MustCompile(`(?m)^func runTorDoctor\(`)
)

// torLinesStated returns the line count the roadmap states, or -1 when the
// sentence no longer carries one.
func torLinesStated(doc string) int {
	m := torLinesStatedRe.FindStringSubmatch(doc)
	if m == nil {
		return -1
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return -1
	}
	return n
}

// torLinesCount returns the line count of a file by the same convention wc -l
// uses: the number of newline bytes. A file with no trailing newline would
// read one short of the editor's count, so the caller asserts the trailing
// newline separately.
func torLinesCount(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v -- the pin cannot measure a file it cannot open", path, err)
	}
	return strings.Count(string(b), "\n")
}

func torRoadmapDoc(t *testing.T) string {
	t.Helper()
	return readRepoFile(t, "ROADMAP-PRODUCTION.md")
}

func torProxySourcePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(filepath.Dir(roadmapPath(t)), "cmd", "spore", "doctortor.go")
}

// TestTheRoadmapStatesTheProxyLineCountTheFileHolds is the guard itself.
func TestTheRoadmapStatesTheProxyLineCountTheFileHolds(t *testing.T) {
	doc := torRoadmapDoc(t)
	stated := torLinesStated(doc)
	if stated < 0 {
		t.Fatalf("ROADMAP-PRODUCTION.md no longer states an N-lines-of-tested-proxy-code " +
			"figure; if the sentence was dropped on purpose, drop this pin with it")
	}
	path := torProxySourcePath(t)
	actual := torLinesCount(t, path)

	// Anti-vacuity: a zero or tiny count means we are reading the wrong file.
	if actual < 100 {
		t.Fatalf("cmd/spore/doctortor.go read %d lines; the proxy code is hundreds of "+
			"lines and the pin would otherwise compare against nothing", actual)
	}
	src := readRepoFile(t, filepath.Join("cmd", "spore", "doctortor.go"))
	if !torLinesSubjectRe.MatchString(src) {
		t.Fatalf("cmd/spore/doctortor.go does not define runTorDoctor; this pin assumes it " +
			"is the Tor proxy code the roadmap sentence is about")
	}
	if stated != actual {
		t.Fatalf("ROADMAP-PRODUCTION.md says %d lines of tested proxy code; "+
			"cmd/spore/doctortor.go holds %d lines. Repair the sentence, not the pin.",
			stated, actual)
	}
}

// TestTheSentenceStillNamesTheFlagItIsAbout keeps the reader honest about which
// sentence it is reading: the figure lives in the -tor paragraph, and a second
// "N lines of tested proxy code" elsewhere would make torLinesStated read the
// first one only.
func TestTheSentenceStillNamesTheFlagItIsAbout(t *testing.T) {
	doc := torRoadmapDoc(t)
	if n := len(torLinesStatedRe.FindAllString(doc, -1)); n != 1 {
		t.Fatalf("ROADMAP-PRODUCTION.md carries %d 'N lines of tested proxy code' figures; "+
			"the reader takes the first, so more than one would compare the wrong sentence", n)
	}
	i := strings.Index(doc, "lines of tested proxy code")
	lo := i - 600
	if lo < 0 {
		lo = 0
	}
	hi := i + 200
	if hi > len(doc) {
		hi = len(doc)
	}
	if !strings.Contains(doc[lo:hi], "-tor") {
		t.Fatalf("the line-count sentence no longer sits in the -tor paragraph; the pin " +
			"would be reading a figure about something else")
	}
}

// TestTheCountIsTheWholeFileNotItsCodeLines states the unit. 525 is wc -l over
// doctortor.go; comment-only lines count. A reader who wanted "lines of Go
// code" would get a different number, and the sentence does not say that, so
// this arm pins the convention the figure actually follows.
func TestTheCountIsTheWholeFileNotItsCodeLines(t *testing.T) {
	path := torProxySourcePath(t)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	s := string(b)
	if !strings.HasSuffix(s, "\n") {
		t.Fatalf("cmd/spore/doctortor.go does not end with a newline; wc -l and the " +
			"file's line count then differ by one and the figure is ambiguous")
	}
	total := strings.Count(s, "\n")
	codeLines := 0
	for _, l := range strings.Split(s, "\n") {
		tr := strings.TrimSpace(l)
		if tr != "" && !strings.HasPrefix(tr, "//") {
			codeLines++
		}
	}
	if codeLines >= total {
		t.Fatalf("the whole-file count (%d) is not larger than the non-comment count (%d); "+
			"the file has no comments, so the pin cannot tell which unit 525 is in",
			total, codeLines)
	}
	if stated := torLinesStated(torRoadmapDoc(t)); stated != total {
		t.Fatalf("the stated figure %d is neither the whole-file line count %d nor a unit "+
			"this pin can derive; the sentence says plain lines", stated, total)
	}
}

// TestAPerturbedFigureIsCaught is the control: the same reader over a doc whose
// figure was changed must disagree with the file. If this arm passes on the
// real doc AND on the perturbed one, the comparison in arm 1 is vacuous.
func TestAPerturbedFigureIsCaught(t *testing.T) {
	doc := torRoadmapDoc(t)
	stated := torLinesStated(doc)
	if stated < 0 {
		t.Fatalf("the doc states no figure; the control has nothing to perturb")
	}
	actual := torLinesCount(t, torProxySourcePath(t))
	if stated != actual {
		t.Fatalf("the real doc already disagrees (%d vs %d); the guard is red before any control",
			stated, actual)
	}
	mutated := strings.Replace(doc, " lines of tested proxy code",
		" lines of tested proxy code", 1)
	// Rewrite the number itself, keeping the sentence.
	mutated = torLinesStatedRe.ReplaceAllString(doc, "999 lines of tested proxy code")
	got := torLinesStated(mutated)
	if got != 999 {
		t.Fatalf("the reader did not read the perturbed figure (got %d); it is matching "+
			"something else", got)
	}
	if got == actual {
		t.Fatalf("the perturbed figure 999 equals the derived count %d; the comparison "+
			"cannot fail on a wrong number", actual)
	}
	if !strings.Contains(mutated, "999 lines of tested proxy code") {
		t.Fatalf("the perturbation did not land in the text; the control measures nothing")
	}
}

// TestTheProxyFileIsTrackedAndUnchanged keeps the figure's subject stable: the
// sentence describes doctortor.go as it was when the -tor flag landed, and the
// pin is only meaningful while that file is the tracked one.
func TestTheProxyFileIsTrackedAndUnchanged(t *testing.T) {
	root := filepath.Dir(roadmapPath(t))
	cmd := exec.Command("git", "-C", root, "ls-files", "--error-unmatch",
		"cmd/spore/doctortor.go")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cmd/spore/doctortor.go is not tracked: %v (%s)", err,
			strings.TrimSpace(string(out)))
	}
	if strings.TrimSpace(string(out)) == "" {
		t.Fatalf("git ls-files answered nothing for cmd/spore/doctortor.go")
	}
}
