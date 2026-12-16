package main

// §1 states that the burn path is "un-bricked with bank tests (`internal/chain/burn_test.go`,
// 3 tests, `AutoBurn` wired in `chain.Watch`)". THE NUMBER IS RIGHT AND NOTHING READS IT.
//
// MEASURED 2026-12-16 at 9d01441: ROADMAP-PRODUCTION.md line 13 states "3 tests" beside
// internal/chain/burn_test.go; the file holds exactly three `func Test` declarations
// (TestWatchAutoBurnsAfterDelivery, TestWatchNoAutoBurnLeavesMessage,
// TestWatchBurnFailureDoesNotBlockDelivery), and grep for the figure across cmd/spore/*_test.go
// finds no reader. The only thing that looks at the count is a FLOOR inside
// roadmap_product_bars_match_the_tree_test.go ("if strings.Count(burnTest, "\nfunc Test") < 3 {
// return false }"). A floor is not a population: add a fourth burn test and the floor stays
// green while the sentence says 3 — the same shape as the fuzz-target floor this repo already
// recorded (countFuzzTargets(t) >= 10 let 14 targets be dropped with the guard green).
//
// This is the said-figure-nothing-reads class one sentence away from the figures already pinned
// (Go pkg counts, doctor checks, fuzz targets, caps references, proxy lines). The sentence is the
// evidence a reader uses to judge how much the burn path is tested, so the figure must be equal
// to the file it names, not merely below it.
//
// WHAT THIS PINS
//  1. the sentence is still present and carries an integer beside the burn_test.go path;
//  2. that integer equals the count of `^func Test` declarations in the file the sentence names,
//     derived from the bytes on disk;
//  3. the file is the burn test the sentence is about (it names the AutoBurn test), so the pin
//     cannot go green against some other file;
//  4. anti-vacuity: the derived count must be > 0;
//  5. A CONTROL THAT FAILS, by value: (a) the same reader over a copy of the doc with the figure
//     changed to 99 reports 99 and disagrees with the file; (b) over a 4-test copy of the file
//     the OLD floor guard still says "covered" while the stated 3 != 4 — so the floor is
//     demonstrably not this guard.

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var burnTestsStatedRe = regexp.MustCompile("`internal/chain/burn_test\\.go`, ([0-9]+) tests")

// burnTestCount returns how many `^func Test` declarations the source carries.
func burnTestCount(src string) int {
	n := 0
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(line, "func Test") {
			n++
		}
	}
	return n
}

// burnCountStated returns the figure the roadmap sentence states, or -1 when the sentence no
// longer carries one.
func burnCountStated(doc string) int {
	m := burnTestsStatedRe.FindStringSubmatch(doc)
	if m == nil {
		return -1
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return -1
	}
	return n
}

// oldBurnFloorGuard is the predicate the tree carried before this pin: a >= 3 floor on the count.
func oldBurnFloorGuard(src string) bool {
	return strings.Count(src, "\nfunc Test") >= 3
}

func burnTestPath(t *testing.T) string {
	t.Helper()
	return readRepoFile(t, "internal/chain/burn_test.go")
}

func burnRoadmapDoc(t *testing.T) string {
	t.Helper()
	return readRepoFile(t, "ROADMAP-PRODUCTION.md")
}

func TestTheRoadmapBurnTestCountEqualsTheFileItNames(t *testing.T) {
	doc := burnRoadmapDoc(t)
	stated := burnCountStated(doc)
	if stated < 0 {
		t.Fatalf("ROADMAP-PRODUCTION.md no longer states a burn_test.go count; if the sentence " +
			"was dropped on purpose, drop this pin with it")
	}
	src := burnTestPath(t)
	actual := burnTestCount(src)
	if actual == 0 {
		t.Fatalf("internal/chain/burn_test.go read 0 `func Test` declarations; the pin is measuring nothing")
	}
	if !strings.Contains(src, "func TestWatchAutoBurnsAfterDelivery(") {
		t.Fatalf("internal/chain/burn_test.go does not hold TestWatchAutoBurnsAfterDelivery; this pin " +
			"assumes it is the burn test the sentence is about")
	}
	if stated != actual {
		t.Fatalf("ROADMAP-PRODUCTION.md says %d burn tests in internal/chain/burn_test.go; the file holds %d. "+
			"Repair the sentence, not the pin.", stated, actual)
	}
}

func TestTheBurnCountIsStatedOnlyOnce(t *testing.T) {
	doc := burnRoadmapDoc(t)
	if n := len(burnTestsStatedRe.FindAllString(doc, -1)); n != 1 {
		t.Fatalf("ROADMAP-PRODUCTION.md carries %d burn_test.go count figures; the reader takes the "+
			"first, so more than one would compare the wrong sentence", n)
	}
}

func TestAPerturbedBurnFigureIsCaught(t *testing.T) {
	doc := burnRoadmapDoc(t)
	stated := burnCountStated(doc)
	if stated < 0 {
		t.Fatalf("the doc states no burn figure; the control has nothing to perturb")
	}
	actual := burnTestCount(burnTestPath(t))
	if stated != actual {
		t.Fatalf("the real doc already disagrees (%d vs %d); the guard is red before any control", stated, actual)
	}
	mutated := burnTestsStatedRe.ReplaceAllString(doc, "`internal/chain/burn_test.go`, 99 tests")
	got := burnCountStated(mutated)
	if got != 99 {
		t.Fatalf("the reader did not read the perturbed figure (got %d); it is matching something else", got)
	}
	if got == actual {
		t.Fatalf("the perturbed figure 99 equals the derived count %d; the comparison cannot fail on a wrong number", actual)
	}
}

// TestTheOldFloorWouldStayGreenOnAFourthTest is the by-value control for the defect itself: the
// floor guard the tree shipped cares about >= 3, so a fourth test keeps it green while the stated
// figure is stale. If this arm ever stops showing that, the floor would already be the guard.
func TestTheOldFloorWouldStayGreenOnAFourthTest(t *testing.T) {
	src := burnTestPath(t)
	four := src + "\nfunc TestAFourthBurnCase(t *testing.T) {\n}\n"
	if !oldBurnFloorGuard(four) {
		t.Fatalf("the old floor guard did not stay green over a 4-test file; the control no longer " +
			"describes the defect it records")
	}
	stated := burnCountStated(burnRoadmapDoc(t))
	if stated != 3 {
		t.Fatalf("this control assumes the pre-fix sentence said 3; it now says %d", stated)
	}
	if fourCount := burnTestCount(four); fourCount == stated {
		t.Fatalf("a 4-test file still reads %d, equal to the stated figure; the control measures nothing", fourCount)
	}
}
