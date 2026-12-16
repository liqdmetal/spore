package main

// docs/RELEASES.md CARRIES A TAG-TO-TAG DIFFSTAT ON SIX RELEASE ENTRIES AND NOTHING
// READ IT.
//
// Each entry opens with a line like
//
//	196 commits, 468 files, +52,159/−563 vs `v0.13.0`.
//
// The figures are supposed to be the diff between that tag and the one it names.
// They were not: they were the figures the working tree held when the entry was
// written (at commit a789ca7 the v0.14.0 line went from a pre-tag cut to another
// pre-tag cut, 196/468 -> 201/475 only after the range was re-measured).
//
// MEASURED at HEAD, by git itself:
//
//	v0.14.0 vs v0.13.0   201 commits, 475 files, +53,211/−579   (doc said 196/468/+52,159/−563)
//	v0.13.0 vs v0.12.0    11 commits,  21 files, +2,322/−25      (doc said 10/21/+2238/−17)
//	v0.12.0 vs v0.11.1     5 commits,  10 files, +1,092/−16      (doc said 9/5/+803/−75)
//	v0.11.1 vs v0.11.0     8 commits,   8 files, +281/−84        (doc said 6/7/+237/−81)
//	v0.11.0 vs v0.10.2    52 commits,  78 files, +14,131/−279    (doc said 49/78/+13,951/−233)
//	v0.8.1  vs v0.8.0     29 commits,  31 files, +7,800/−159     (doc said 29/31/+7800/−159, the one that matched)
//
// ARMS
//  1. every stat line in RELEASES.md resolves to a pair of tags that exist, and the
//     derived numbers equal the line: commits, files, insertions, deletions;
//  2. the population is not empty: at least six entries are derived, and each tag
//     named as a base resolves to a commit object;
//  3. BY VALUE: the pre-fix blob e1bc0d45 carries the defect — its v0.14.0 line
//     states 196 commits where git says 201, so the same reader grades it red;
//  4. MUTATION: changing one derived count in memory is reported as a mismatch.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The RELEASES.md blob as it stood at 2407763 (HEAD before the correction).
const releasesPreFixBlob = "e1bc0d458644e52fd09efc258881366949e2f8f5"

var releasesHeadingRe = regexp.MustCompile(`^## (v[0-9]+\.[0-9]+\.[0-9]+)`)
var releasesStatRe = regexp.MustCompile(`^(\d+) commits, (\d+) files, \+([\d,]+)/[−-]([\d,]+) vs ` + "`" + `(v[0-9]+\.[0-9]+\.[0-9]+)` + "`")

type releaseStat struct {
	tag   string
	base  string
	comm  int
	file  int
	ins   int
	del   int
	whole string
}

func parseReleaseStats(text string) []releaseStat {
	// Normalise CRLF so a Windows checkout reads the same as the blob.
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var out []releaseStat
	cur := ""
	for _, line := range strings.Split(text, "\n") {
		if m := releasesHeadingRe.FindStringSubmatch(line); m != nil {
			cur = m[1]
			continue
		}
		if m := releasesStatRe.FindStringSubmatch(line); m != nil && cur != "" {
			comm, _ := strconv.Atoi(m[1])
			file, _ := strconv.Atoi(m[2])
			ins, _ := strconv.Atoi(strings.ReplaceAll(m[3], ",", ""))
			del, _ := strconv.Atoi(strings.ReplaceAll(m[4], ",", ""))
			out = append(out, releaseStat{tag: cur, base: m[5], comm: comm, file: file, ins: ins, del: del, whole: line})
		}
	}
	return out
}

var releasesGitRe = regexp.MustCompile(`(\d+) files? changed(?:, (\d+) insertions?\(\+\))?(?:, (\d+) deletions?\(-\))?`)

func releasesGit(t *testing.T, root string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
	out, err := cmd.Output()
	return string(out), err
}

// derivedFor measures one stat line against git itself.
func derivedFor(t *testing.T, root string, s releaseStat) (comm, file, ins, del int, ok bool) {
	t.Helper()
	if _, err := releasesGit(t, root, "rev-parse", "-q", "--verify", "refs/tags/"+s.tag+"^{commit}"); err != nil {
		return 0, 0, 0, 0, false
	}
	if _, err := releasesGit(t, root, "rev-parse", "-q", "--verify", "refs/tags/"+s.base+"^{commit}"); err != nil {
		return 0, 0, 0, 0, false
	}
	cnt, err := releasesGit(t, root, "rev-list", "--count", s.base+".."+s.tag)
	if err != nil {
		return 0, 0, 0, 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(cnt))
	if err != nil {
		return 0, 0, 0, 0, false
	}
	ds, err := releasesGit(t, root, "diff", "--shortstat", s.base, s.tag)
	if err != nil {
		return 0, 0, 0, 0, false
	}
	m := releasesGitRe.FindStringSubmatch(ds)
	if m == nil {
		return 0, 0, 0, 0, false
	}
	f, _ := strconv.Atoi(m[1])
	a, _ := strconv.Atoi(m[2])
	d, _ := strconv.Atoi(m[3])
	return n, f, a, d, true
}

func checkReleaseLine(t *testing.T, root string, s releaseStat) (bool, string) {
	t.Helper()
	c, f, a, d, ok := derivedFor(t, root, s)
	if !ok {
		return false, "could not derive " + s.tag + " vs " + s.base
	}
	if c != s.comm || f != s.file || a != s.ins || d != s.del {
		return false, s.tag + " states " + strconv.Itoa(s.comm) + "/" + strconv.Itoa(s.file) +
			"/+" + strconv.Itoa(s.ins) + "/-" + strconv.Itoa(s.del) + " but git measures " +
			strconv.Itoa(c) + "/" + strconv.Itoa(f) + "/+" + strconv.Itoa(a) + "/-" + strconv.Itoa(d)
	}
	return true, ""
}

func TestReleasesDocDiffstatsAreTheTagRangesGitMeasures(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "docs", "RELEASES.md"))
	if err != nil {
		t.Fatalf("read docs/RELEASES.md: %v", err)
	}
	stats := parseReleaseStats(string(raw))
	if len(stats) < 6 {
		t.Fatalf("population too small: %d stat lines parsed; a reader that sees none cannot vouch for any", len(stats))
	}
	for _, s := range stats {
		ok, why := checkReleaseLine(t, root, s)
		if !ok {
			t.Errorf("RELEASES.md line is not the diff its tags give: %s", why)
		}
	}
}

func TestReleasesDocPreFixBlobCarriesTheWrongFigures(t *testing.T) {
	root := repoRoot(t)
	out, err := releasesGit(t, root, "cat-file", "blob", releasesPreFixBlob)
	if err != nil {
		t.Fatalf("read pre-fix blob %s: %v", releasesPreFixBlob[:12], err)
	}
	stats := parseReleaseStats(out)
	if len(stats) < 6 {
		t.Fatalf("pre-fix blob parsed %d stat lines; it is not the document this pin replaces", len(stats))
	}
	bad := 0
	for _, s := range stats {
		ok, _ := checkReleaseLine(t, root, s)
		if !ok {
			bad++
		}
	}
	if bad == 0 {
		t.Fatalf("the pre-fix blob %s already satisfies the measurement; the pin measures nothing", releasesPreFixBlob[:12])
	}
	// By value: the v0.14.0 line must state 196 commits where git says 201.
	for _, s := range stats {
		if s.tag == "v0.14.0" && s.comm != 196 {
			t.Fatalf("pre-fix v0.14.0 line states %d commits, expected 196 for this blob", s.comm)
		}
	}
}

func TestReleasesDocReaderReportsAMutatedCount(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "docs", "RELEASES.md"))
	if err != nil {
		t.Fatalf("read docs/RELEASES.md: %v", err)
	}
	stats := parseReleaseStats(string(raw))
	if len(stats) == 0 {
		t.Fatal("no stat lines parsed")
	}
	s := stats[0]
	ok, _ := checkReleaseLine(t, root, s)
	if !ok {
		t.Fatalf("first line already fails before mutation: %s", s.whole)
	}
	s.comm++
	if ok, _ := checkReleaseLine(t, root, s); ok {
		t.Fatalf("mutating the commit count by +1 still passed; the reader ignores the number")
	}
}
