package wirefuzz

// THE FIRST FUZZ HARVEST IN docs/WIRE_SPEC.md WAS DESCRIBED BY FOUR FIGURES
// NO TEST READ, AND ONE OF THEM WAS OFF BY ONE AGAINST THE COMMIT ITSELF.
//
// MEASURED 2026-12-16 at d102651, docs/WIRE_SPEC.md read:
//
//     A store that only grows stops being reviewable — the first harvest here added
//     515 files, 202 of them from one target — so a save also *minimizes*. ...
//     entries covering the union: 89 of 515 here, including 65 of the 202.
//
// The commit that did the harvest is 3d6ed29 ("test(fuzz): keep the discovered
// corpus so it compounds across runs", 2026-10-06). By value it ADDED 514 files
// under testdata/fuzz (201 of them in FuzzFabricRPC2Frame), and the target
// already held one entry from before (7b17e40587ffedf7 at 3d6ed29^), so the
// store after the harvest held 515 files and that target held 202. The outcome
// figures were right and the verb was wrong: "added 515" names 514 files.
//
// The minimize commit is 908a60b ("test(fuzz): minimize the corpus to a
// covering set on save"). Of the 514 added, 88 survive it (64 in that target);
// with the one pre-existing entry that is the stated 89 of 515 and 65 of the
// 202. 515 of the store minus 115 left after the pass is 400 dropped -- the
// doc's "It drops the rest" claim is that arithmetic.
//
// WHAT THIS PINS
//  1. derived: how many fuzz corpus files 3d6ed29 added, how many from the
//     largest target, how many that target already held, what the store held
//     after it;
//  2. derived: how many of the added files survive 908a60b and how many of the
//     largest target's entries in the store survive it;
//  3. the doc states each of those six numbers and they equal the derived ones;
//  4. anti-vacuity: the added count is not zero and the largest target is not
//     the whole store;
//  5. by-value control on pre-fix blob 53bf10b4: the sentence said the harvest
//     "added 515 files", which disagrees with the 514 that commit added, and the
//     fixed sentence does not carry that wording.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

//: docs/WIRE_SPEC.md as it stood before this fix, pinned by object id.
const wirespecHarvestPreFixBlob = "53bf10b4eb570511187020c50dca0eb55b933de8"

const (
	wirespecHarvestCommit  = "3d6ed29e53edc4e3cb09076efde1fa7634db285d"
	wirespecMinimizeCommit = "908a60bffe243dcc6d3a5f7671df593309ffebb9"
)

var (
	wsHarvestLeftRe   = regexp.MustCompile(`weighed (\d+) discovered entries, (\d+) of them from one target`)
	wsHarvestAddedRe  = regexp.MustCompile(`the harvest(?: commit)? added (\d+) of (?:them|the \d+) \((\d+) in that target\)`)
	wsHarvestHeldRe   = regexp.MustCompile(`the target already held (?:the )?(one|\d+) entry`)
	wsHarvestSurvRe   = regexp.MustCompile(`(\d+) of (\d+) here, including (\d+) of the (\d+)`)
)

func wsGit(t *testing.T, root string, args ...string) string {
	t.Helper()
	full := append([]string{"-c", "core.hooksPath="}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func wsRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		t.Skipf("not a git checkout (%s); the harvest figures are read from history", root)
	}
	return root
}

func wsLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func wsTargetOf(path string) string {
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return ""
	}
	return parts[len(parts)-2]
}

// wsHarvestFigures derives the six numbers from the two commits.
type wsHarvestFigures struct {
	added, addedBig          int
	heldBeforeInBig          int
	storeAfter, bigAfter     int
	surviveAdded, surviveBig int
	leaveStore               int
	big                      string
}

func wsMeasureHarvest(t *testing.T, root string) wsHarvestFigures {
	t.Helper()
	var f wsHarvestFigures

	added := wsLines(wsGit(t, root, "show", "--diff-filter=A", "--name-only", "--format=", wirespecHarvestCommit))
	var corpusAdded []string
	perTarget := map[string]int{}
	for _, p := range added {
		if strings.Contains(p, "testdata/fuzz/") {
			corpusAdded = append(corpusAdded, p)
			perTarget[wsTargetOf(p)]++
		}
	}
	f.added = len(corpusAdded)
	if f.added == 0 {
		t.Fatalf("the harvest commit %s added no fuzz corpus files -- the census read the wrong commit or path", wirespecHarvestCommit[:12])
	}
	best := 0
	for tgt, n := range perTarget {
		if n > best || (n == best && tgt < f.big) {
			best, f.big = n, tgt
		}
	}
	f.addedBig = best

	beforeBig := wsLines(wsGit(t, root, "ls-tree", "-r", "--name-only", wirespecHarvestCommit+"^"))
	afterBig := wsLines(wsGit(t, root, "ls-tree", "-r", "--name-only", wirespecHarvestCommit))
	left := wsLines(wsGit(t, root, "ls-tree", "-r", "--name-only", wirespecMinimizeCommit))

	in := func(list []string, path string) bool {
		for _, l := range list {
			if l == path {
				return true
			}
		}
		return false
	}
	// The doc counts DISCOVERED entries, not the whole store: the 26 `seedcorpus`
	// seeds sit outside it (3d6ed29^ held 27 entries: 26 seeds + 1 discovery).
	countAnd := func(list []string, pred func(string) bool) int {
		n := 0
		for _, l := range list {
			if strings.Contains(l, "testdata/fuzz/") && !strings.Contains(l, "/seedcorpus/") && pred(l) {
				n++
			}
		}
		return n
	}
	bigHas := func(l string) bool { return wsTargetOf(l) == f.big }

	f.heldBeforeInBig = countAnd(beforeBig, bigHas)
	f.storeAfter = countAnd(afterBig, func(string) bool { return true })
	f.bigAfter = countAnd(afterBig, bigHas)
	f.leaveStore = countAnd(left, func(string) bool { return true })
	f.surviveAdded = countAnd(left, func(l string) bool { return in(corpusAdded, l) })
	f.surviveBig = countAnd(left, func(l string) bool { return bigHas(l) && in(corpusAdded, l) })
	return f
}

func wsRoadmapJoined(t *testing.T, text string) string {
	t.Helper()
	return strings.Join(strings.Fields(text), " ")
}

func wsStatedNums(t *testing.T, joined string) (left, target, added, addedBig, held int, s1, s2, s3, s4 int) {
	t.Helper()
	m := wsHarvestLeftRe.FindStringSubmatch(joined)
	if m == nil {
		t.Fatalf("the WIRE_SPEC sentence no longer states how many discovered entries the harvest weighed and the largest target's share")
	}
	left, _ = strconv.Atoi(m[1])
	target, _ = strconv.Atoi(m[2])
	m = wsHarvestAddedRe.FindStringSubmatch(joined)
	if m == nil {
		t.Fatalf("the WIRE_SPEC sentence no longer states how many files the harvest added")
	}
	added, _ = strconv.Atoi(m[1])
	//: m[2] is the largest target's share of the added files
	addedBig, _ = strconv.Atoi(m[2])
	m = wsHarvestHeldRe.FindStringSubmatch(joined)
	if m == nil {
		t.Fatalf("the WIRE_SPEC sentence no longer states what the target already held")
	}
	if m[1] == "one" {
		held = 1
	} else {
		held, _ = strconv.Atoi(m[1])
	}
	m = wsHarvestSurvRe.FindStringSubmatch(joined)
	if m == nil {
		t.Fatalf("the WIRE_SPEC sentence no longer states the covering-set sizes")
	}
	s1, _ = strconv.Atoi(m[1])
	s2, _ = strconv.Atoi(m[2])
	s3, _ = strconv.Atoi(m[3])
	s4, _ = strconv.Atoi(m[4])
	return
}

func TestTheWireSpecHarvestFiguresAreTheCommitsTheyDescribe(t *testing.T) {
	root := wsRepoRoot(t)
	f := wsMeasureHarvest(t, root)

	if f.addedBig >= f.added {
		t.Fatalf("largest target %s accounts for %d of %d added files -- expected one target to be a share, not the whole store", f.big, f.addedBig, f.added)
	}

	doc := readWireSpec(t, root)
	joined := wsRoadmapJoined(t, doc)
	left, target, added, addedBig, held, s1, s2, s3, s4 := wsStatedNums(t, joined)

	if left != f.storeAfter {
		t.Errorf("WIRE_SPEC states the harvest weighed %d discovered entries; commit %s leaves %d outside seedcorpus", left, wirespecHarvestCommit[:12], f.storeAfter)
	}
	if target != f.bigAfter {
		t.Errorf("WIRE_SPEC states %d files from one target; the store holds %d in %s", target, f.bigAfter, f.big)
	}
	if added != f.added {
		t.Errorf("WIRE_SPEC states the harvest added %d files; commit %s added %d", added, wirespecHarvestCommit[:12], f.added)
	}
	if addedBig != f.addedBig {
		t.Errorf("WIRE_SPEC states %d of the added files are in the largest target; the commit added %d in %s", addedBig, f.addedBig, f.big)
	}
	if held != f.heldBeforeInBig {
		t.Errorf("WIRE_SPEC states the target already held %d entr(y/ies); the tree at %s^ holds %d in %s", held, wirespecHarvestCommit[:12], f.heldBeforeInBig, f.big)
	}
	if added+held != left {
		t.Errorf("the stated arithmetic does not close: %d added + %d already held != %d in the store", added, held, left)
	}
	if addedBig+held != target {
		t.Errorf("the stated arithmetic does not close for the target: %d added + %d already held != %d", addedBig, held, target)
	}

	wantSurvTotal := f.surviveAdded + f.heldBeforeInBig
	wantSurvBig := f.surviveBig + f.heldBeforeInBig
	if s1 != wantSurvTotal {
		t.Errorf("WIRE_SPEC states %d entries cover the union; %d of the added survivors + %d pre-existing = %d at %s", s1, f.surviveAdded, f.heldBeforeInBig, wantSurvTotal, wirespecMinimizeCommit[:12])
	}
	if s2 != f.storeAfter {
		t.Errorf("WIRE_SPEC states the covering set is %d of %d; the store held %d", s1, s2, f.storeAfter)
	}
	if s3 != wantSurvBig {
		t.Errorf("WIRE_SPEC states %d of the %d from the largest target are kept; %d added survivors + %d pre-existing = %d", s3, s4, f.surviveBig, f.heldBeforeInBig, wantSurvBig)
	}
	if s4 != target {
		t.Errorf("WIRE_SPEC states %d of the %d; the target holds %d", s3, s4, target)
	}
	if f.surviveBig == 0 {
		t.Errorf("the covering set kept none of the largest target's added entries (%s) -- the census read the wrong target", f.big)
	}
	if f.leaveStore <= 0 || f.leaveStore >= f.storeAfter {
		t.Errorf("the minimize pass left %d of %d -- a pass that removes nothing or everything is not the measured one", f.leaveStore, f.storeAfter)
	}
}

// TestControlThePreFixHarvestSentenceNamedTheWrongAddend reads the pre-fix text
// by value: it said the harvest "added 515 files", while the commit added 514.
func TestControlThePreFixHarvestSentenceNamedTheWrongAddend(t *testing.T) {
	root := wsRepoRoot(t)
	f := wsMeasureHarvest(t, root)

	raw := wsGit(t, root, "cat-file", "blob", wirespecHarvestPreFixBlob)
	old := wsRoadmapJoined(t, raw)
	if !strings.Contains(old, "the first harvest here added 515 files") {
		t.Fatalf("the pre-fix blob does not carry the sentence this pin was written against: %s", truncateForTest(old))
	}
	if strings.Contains(old, "the harvest added 514") {
		t.Fatalf("the pre-fix blob already states 514 -- it is not the pre-fix text")
	}

	fixed := wsRoadmapJoined(t, readWireSpec(t, root))
	if strings.Contains(fixed, "here added 515 files") {
		t.Fatalf("the fixed sentence still says the harvest added 515 files; commit %s added %d", wirespecHarvestCommit[:12], f.added)
	}
	if !strings.Contains(fixed, "the harvest commit added 514") {
		t.Fatalf("the fixed sentence does not state the 514 the harvest commit added")
	}
}

func truncateForTest(s string) string {
	if len(s) > 240 {
		return s[:240] + "..."
	}
	return s
}

func readWireSpec(t *testing.T, root string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "docs", "WIRE_SPEC.md"))
	if err != nil {
		t.Fatalf("read docs/WIRE_SPEC.md: %v", err)
	}
	return string(b)
}

var _ = sort.Strings
