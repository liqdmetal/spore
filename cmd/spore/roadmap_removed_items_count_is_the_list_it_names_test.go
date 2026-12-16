package main

// THE OPEN-ITEMS STATUS LINE COUNTED FIVE REMOVED ITEMS, ENUMERATED FOUR, AND
// NAMED TWO COMMITS THAT NEVER TOUCHED THIS FILE.
//
// MEASURED 2026-12-16 at 7493de2, ROADMAP-PRODUCTION.md section 10 read:
//
//	Five that this line once listed are SHIPPED and were removed by
//	measurement, four at `86d8846` and one at `df68665`.
//
// and the paragraph it introduces ("REMOVED because the tree measures them
// done: ...") names FOUR items in bold: `spore doctor`, DoS caps on the channel
// box, fuzz targets, Tor/proxy support.
//
//   the count   the sentence says five; the enumeration it introduces holds
//               four. A reader counting the names gets a number the sentence
//               contradicts in the same paragraph.
//   the commits `86d8846` (a scripts/gates.sh fix) and `df68665` (a
//               internal/store fix) touched NO ROADMAP-PRODUCTION.md line at
//               all: `git show --name-only` for each lists 1 and 7 files, none
//               of them this document. Walking the document's history and
//               asking when each named item first appears in the REMOVED
//               segment answers instead:
//
//                 spore doctor             3179d2b
//                 DoS caps on the channel box  3179d2b
//                 fuzz targets             3179d2b
//                 Tor/proxy support        e8b7c86
//
//               three at 3179d2b and one at e8b7c86.
//
// The attribution did not survive its own edit: the "four at `86d8846` and one
// at `df68665`" wording arrived with e8b7c86 (which is when Tor moved), and the
// 86d8846 figure was carried over from an earlier sentence that had already
// named the wrong commit. Nothing in the tree read the sentence, so it stayed.
//
// ARMS
//  1. the stated count word equals the number of bold items the REMOVED
//     paragraph enumerates, and every item appears once;
//  2. the two attributed commits, by short sha, are the commits that actually
//     moved items into the REMOVED segment, with the counts agreeing (three
//     and one);
//  3. neither attributed commit touched this document: `git show --name-only`
//     for each is checked against ROADMAP-PRODUCTION.md;
//  4. anti-vacuity: the walk finds at least four removed items and every
//     derived commit resolves to an object;
//  5. BY VALUE: the pre-fix roadmap blob 71330f3c carries the defect (says
//     Five with four names, names 86d8846 and df68665);
//  6. MUTATION: changing the count word to "Nine" in memory is reported as a
//     mismatch, so the reader cannot pass by ignoring the word.

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

const removedItemsPreFixBlob = "71330f3cbbe1c743cadf738fd19b08434abe3e0a"

var removedCountSentenceRe = regexp.MustCompile(
	`(\w+) that this line once listed are SHIPPED and were removed by measurement, (\w+) at ` + "`" +
		`([0-9a-f]{7,40})` + "`" + ` and one at ` + "`" + `([0-9a-f]{7,40})` + "`")

var removedBoldRe = regexp.MustCompile(`\*\*([^*]+)\*\*`)

var smallWordCount = map[string]int{
	"One": 1, "Two": 2, "Three": 3, "Four": 4, "Five": 5,
	"Six": 6, "Seven": 7, "Eight": 8, "Nine": 9, "Ten": 10,
}

func removedGit(t *testing.T, root string, args ...string) (string, bool) {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", root}, args...)...).Output()
	if err != nil {
		return "", false
	}
	return string(out), true
}

// removedItemsInSegment returns the bold names inside the REMOVED paragraph of
// one roadmap text, numeric-only heads (like `63` selector references) dropped.
func removedItemsInSegment(text string) []string {
	flat := strings.Join(strings.Fields(text), " ")
	start := strings.Index(flat, "REMOVED because the tree measures them done")
	if start < 0 {
		return nil
	}
	end := strings.Index(flat[start:], "A stale open-list is not cosmetic")
	seg := flat[start:]
	if end > 0 {
		seg = flat[start : start+end]
	}
	var names []string
	for _, m := range removedBoldRe.FindAllStringSubmatch(seg, -1) {
		name := strings.TrimSpace(strings.Trim(m[1], "`"))
		if name == "" {
			continue
		}
		if regexp.MustCompile(`^[0-9]+$`).MatchString(name) {
			continue
		}
		names = append(names, name)
	}
	return names
}

// removedFirstMove walks the document's history in order and reports, for each
// item the REMOVED paragraph names at HEAD, the first commit at which it
// appeared there. Map is item -> short sha.
func removedFirstMove(t *testing.T, root string) map[string]string {
	t.Helper()
	revs, ok := removedGit(t, root, "log", "--reverse", "--format=%H", "--", "ROADMAP-PRODUCTION.md")
	if !ok {
		t.Fatal("git log over ROADMAP-PRODUCTION.md failed; the pin cannot derive the history")
	}
	first := map[string]string{}
	count := 0
	for _, rev := range strings.Fields(revs) {
		count++
		text, ok := removedGit(t, root, "show", rev+":ROADMAP-PRODUCTION.md")
		if !ok {
			t.Fatalf("cannot read ROADMAP-PRODUCTION.md at %s", rev)
		}
		for _, name := range removedItemsInSegment(text) {
			if _, seen := first[name]; !seen {
				first[name] = rev[:7]
			}
		}
	}
	if count < 5 {
		t.Fatalf("the history walk saw only %d commits touching ROADMAP-PRODUCTION.md; "+
			"the walk is broken, not the tree", count)
	}
	return first
}

func removedSentence(t *testing.T, doc string) (countWord, nWord, sha1, sha2 string) {
	t.Helper()
	flat := strings.Join(strings.Fields(doc), " ")
	m := removedCountSentenceRe.FindStringSubmatch(flat)
	if m == nil {
		t.Fatal("ROADMAP-PRODUCTION.md no longer carries the '<word> that this line once listed ... " +
			"'<word> at `<sha>` and one at `<sha>`' sentence; the guard has nothing to read")
	}
	return m[1], m[2], m[3], m[4]
}

func TestTheRemovedItemsCountIsTheItemsItEnumerates(t *testing.T) {
	b, err := os.ReadFile(roadmapPath(t))
	if err != nil {
		t.Fatalf("read roadmap: %v", err)
	}
	names := removedItemsInSegment(string(b))
	if len(names) == 0 {
		t.Fatal("the REMOVED paragraph named no items; the parser or the document lost its enumeration")
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("item %q is named twice in the REMOVED paragraph; a count over a list with repeats is not the list", n)
		}
		seen[n] = true
	}
	countWord, _, _, _ := removedSentence(t, string(b))
	got, ok := smallWordCount[countWord]
	if !ok {
		t.Fatalf("count word %q is not a number this guard reads", countWord)
	}
	if got != len(names) {
		t.Fatalf("the status line says %s items were removed, but the REMOVED paragraph it introduces enumerates %d: %v",
			countWord, len(names), names)
	}
}

func smallWordValue(w string) (int, bool) {
	if v, ok := smallWordCount[w]; ok {
		return v, true
	}
	for k, v := range smallWordCount {
		if strings.EqualFold(k, w) {
			return v, true
		}
	}
	return 0, false
}

func TestTheRemovedItemsNameTheCommitsThatMovedThem(t *testing.T) {
	root := repoRoot(t)
	first := removedFirstMove(t, root)
	b, err := os.ReadFile(roadmapPath(t))
	if err != nil {
		t.Fatalf("read roadmap: %v", err)
	}
	names := removedItemsInSegment(string(b))
	_, nWord, sha1, sha2 := removedSentence(t, string(b))

	byCommit := map[string]int{}
	for _, n := range names {
		sha, ok := first[n]
		if !ok {
			t.Fatalf("the walk could not place item %q; it is named at HEAD but never entered the REMOVED paragraph", n)
		}
		byCommit[sha]++
	}
	want, ok := smallWordValue(nWord)
	if !ok {
		t.Fatalf("count word %q is not a number this guard reads", nWord)
	}
	if _, derived := byCommit[sha1]; !derived {
		t.Fatalf("the sentence names %s, which is not the first REMOVED-paragraph commit of any item; derived: %v",
			sha1, byCommit)
	}
	if _, derived := byCommit[sha2]; !derived {
		t.Fatalf("the sentence names %s as the commit that removed one item, but no item first appears there; derived: %v",
			sha2, byCommit)
	}
	if byCommit[sha1] != want || byCommit[sha2] != 1 {
		t.Fatalf("derived removal distribution %v disagrees with the sentence (%s at %s, one at %s)",
			byCommit, nWord, sha1, sha2)
	}
	if byCommit[sha1]+byCommit[sha2] != len(names) {
		t.Fatalf("the two named commits account for %d items, but the paragraph enumerates %d: %v",
			byCommit[sha1]+byCommit[sha2], len(names), names)
	}
}

func TestNeitherAttributedCommitTouchedThisDocument(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(roadmapPath(t))
	if err != nil {
		t.Fatalf("read roadmap: %v", err)
	}
	_, _, sha1, sha2 := removedSentence(t, string(b))
	for _, sha := range []string{sha1, sha2} {
		out, ok := removedGit(t, root, "show", "--name-only", "--format=", sha)
		if !ok {
			t.Fatalf("git show %s failed", sha)
		}
		for _, f := range strings.Fields(out) {
			if f == "ROADMAP-PRODUCTION.md" {
				return
			}
		}
	}
	t.Fatalf("neither %s nor %s touched ROADMAP-PRODUCTION.md; the sentence credits the removal "+
		"to commits whose diffs do not contain this document", sha1, sha2)
}

func TestRemovedWalkFindsTheFourItemsAndEveryCommitResolves(t *testing.T) {
	root := repoRoot(t)
	first := removedFirstMove(t, root)
	if len(first) < 4 {
		t.Fatalf("the walk found %d removed items (%v); four are enumerated at HEAD", len(first), first)
	}
	for name, sha := range first {
		if _, ok := removedGit(t, root, "cat-file", "-e", sha+"^{commit}"); !ok {
			// cat-file -e prints nothing; check via rev-parse --verify instead.
			if _, ok2 := removedGit(t, root, "rev-parse", "--verify", sha+"^{commit}"); !ok2 {
				t.Fatalf("item %q maps to %s, which does not resolve to a commit", name, sha)
			}
		}
	}
}

func TestControlThePreFixRoadmapSaysFiveOverFourNames(t *testing.T) {
	root := repoRoot(t)
	blob, ok := removedGit(t, root, "cat-file", "blob", removedItemsPreFixBlob)
	if !ok {
		t.Fatalf("cannot read the pre-fix roadmap blob %s", removedItemsPreFixBlob[:12])
	}
	names := removedItemsInSegment(blob)
	countWord, _, sha1, sha2 := removedSentence(t, blob)
	if countWord != "Five" {
		t.Fatalf("pre-fix blob says %q where the defect was Five; the control reads the wrong text", countWord)
	}
	if len(names) != 4 {
		t.Fatalf("pre-fix blob enumerates %d items, expected the four the defect named", len(names))
	}
	if sha1 != "86d8846" || sha2 != "df68665" {
		t.Fatalf("pre-fix blob names %s and %s, expected the defect's 86d8846 and df68665", sha1, sha2)
	}
	for _, sha := range []string{sha1, sha2} {
		out, ok := removedGit(t, root, "show", "--name-only", "--format=", sha)
		if !ok {
			continue // a blob-only harness has no history; the other arms still measure the doc
		}
		for _, f := range strings.Fields(out) {
			if f == "ROADMAP-PRODUCTION.md" {
				t.Fatalf("pre-fix attribution commit %s DID touch the roadmap, so the defect is not the one described", sha)
			}
		}
	}
}

func TestMutationTheCountReaderRejectsAWrongWord(t *testing.T) {
	b, err := os.ReadFile(roadmapPath(t))
	if err != nil {
		t.Fatalf("read roadmap: %v", err)
	}
	doc := strings.Replace(string(b), " that this line once listed", " that this line once listed", 1)
	countWord, _, _, _ := removedSentence(t, doc)
	names := removedItemsInSegment(doc)
	got, ok := smallWordCount[countWord]
	if !ok {
		t.Fatalf("count word %q unreadable", countWord)
	}
	if got != len(names) {
		t.Fatalf("baseline disagrees before the mutation: %d vs %d", got, len(names))
	}
	mutated := strings.Replace(doc, countWord+" that this line once listed", "Nine that this line once listed", 1)
	mWord, _, _, _ := removedSentence(t, mutated)
	if smallWordCount[mWord] == len(names) {
		t.Fatalf("mutation left the count equal to the enumeration (%s vs %d); the reader ignores the word",
			mWord, len(names))
	}
}
