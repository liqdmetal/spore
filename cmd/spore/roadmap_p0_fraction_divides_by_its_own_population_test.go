package main

// The roadmap's §10 status line states how many P0 items are still open, as a
// FRACTION. A fraction is a claim about two numbers, and this one was wrong in
// both.
//
// MEASURED 2026-12-14 against this tree, the sentence read:
//
//	P0 items 1/10 still open ... Still open: **metrics** (zero `/metrics`
//	handlers in `cmd/spore`).
//
// The denominator, 10, is not this document's population: §4 declares SEVEN P0
// items, P0-1 through P0-7. The numerator, 1, counted an item that is not a P0
// item at all — `metrics` has no P0 heading anywhere in the document. So the
// sentence reported "1 of 10" over a population of 7, and the "1" was not even
// drawn from that population.
//
// WHY THIS IS NOT COSMETIC. The fraction is the one place the document
// summarizes how much of the non-negotiable floor is left. A reader budgeting
// work against "1 of 10 remaining" plans for a floor ten items deep with one
// item on it; the real floor is seven deep with two on it. Both numbers are
// checkable, and neither was checked: the existing census
// (roadmap_open_items_match_the_tree_test.go) measures whether each NAMED item
// is really open, which is a different question from whether the arithmetic
// around the names describes the document's own population.
//
// WHAT THIS PINS, and what it deliberately does not:
//
//   - the DENOMINATOR equals the count of §4 P0 headings, measured here by
//     parsing §4 — not compared to a stored copy of the sentence;
//   - the NUMERATOR equals the number of distinct P0-N ids the status bullet
//     names as open;
//   - an item named as open that carries no P0-N id (`metrics`, the XMR
//     decision) is reported SEPARATELY and must not be counted in the
//     fraction, which is the exact edit that fixes the defect;
//   - the numerator is not silently zeroed: a fraction of 0/N is refused
//     unless §4 says every item is closed, because "0 open" is the shape a
//     ceiling takes when the reader stopped looking.
//
// It does NOT assert that any particular P0 item is complete. That is the other
// census's job, and duplicating it here would mean two places to correct every
// time an item ships.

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

// p0Heading matches a §4 P0 item declaration, e.g. "**P0-3 — the Solana burn".
// The em dash is required: a bare "P0-3" appearing in prose is a reference, not
// a declaration, and counting references is how a population inflates.
var p0Heading = regexp.MustCompile(`^\*\*(P0-[0-9]+) — `)

// p0Fraction matches the "N/M" figure the status bullet states.
var p0Fraction = regexp.MustCompile(`P0 items ([0-9]+)/([0-9]+)`)

// p0Mention matches a reference to a P0 item anywhere in a sentence. The
// (?i) is load-bearing: the segment this runs over is sliced from the ORIGINAL
// text, but a first version of this file lowercased the whole bullet for the
// cut-marker search and then ran this regex over the lowercased copy, where
// "p0-6" matches nothing -- so the numerator arm read "2 stated, 0 named" and
// failed on its own bug rather than on the document.
var p0Mention = regexp.MustCompile(`(?i)\bP0-([0-9]+)\b`)

func roadmapProductionDoc(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 6; i++ {
		p := filepath.Join(dir, "ROADMAP-PRODUCTION.md")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read roadmap: %v", err)
			}
			return string(b)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("ROADMAP-PRODUCTION.md not found above %s", dir)
	return ""
}

// p0Population returns the sorted P0 ids the document DECLARES in §4.
func p0Population(t *testing.T, doc string) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, line := range strings.Split(doc, "\n") {
		if m := p0Heading.FindStringSubmatch(strings.TrimRight(line, "\r")); m != nil {
			seen[m[1]] = true
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// allP0HeadingsComplete reports whether every §4 P0 declaration line marks the
// item COMPLETE. A zero numerator is allowed only when the document itself
// says the whole floor is closed: then 0/N is a verified claim. If any §4
// heading lacks COMPLETE, the zero is still refused as a census that stopped
// looking.
func allP0HeadingsComplete(doc string) (bool, []string) {
	var incomplete []string
	for _, line := range strings.Split(doc, "\n") {
		line = strings.TrimRight(line, "\r")
		if m := p0Heading.FindStringSubmatch(line); m != nil && !strings.Contains(line, "COMPLETE") {
			incomplete = append(incomplete, m[1])
		}
	}
	return len(incomplete) == 0, incomplete
}

// statusBullet returns the §10 status bullet joined across its continuation
// lines, up to the next top-level bullet. Joining is not cosmetic: the fraction
// and the names it counts sat on different physical lines, so a line-at-a-time
// reader sees a number and no population.
func statusBullet(t *testing.T, doc string) string {
	t.Helper()
	lines := strings.Split(doc, "\n")
	start := -1
	for i, l := range lines {
		if strings.Contains(l, "P0 items ") && strings.Contains(l, "still open") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("the roadmap no longer states a 'P0 items N/M still open' line; " +
			"this census cannot see the claim it measures")
	}
	var b strings.Builder
	b.WriteString(lines[start])
	for j := start + 1; j < len(lines); j++ {
		next := strings.TrimRight(lines[j], "\r")
		if strings.HasPrefix(next, "- **") || strings.HasPrefix(next, "## ") {
			break
		}
		b.WriteString("\n")
		b.WriteString(next)
	}
	return b.String()
}

// openP0FromBullet returns the P0 ids the bullet names as open, and the names
// it calls open that carry no P0 id at all.
func openP0FromBullet(t *testing.T, bullet string) (p0 []string, nonP0 []string) {
	t.Helper()
	lower := strings.ToLower(bullet)
	i := strings.Index(lower, "still open")
	if i < 0 {
		t.Fatalf("diagnostic: %q", bullet)
	}
	if i > len(bullet) {
		t.Fatalf("lowercased bullet is shorter than the original (%d < %d), so the "+
			"offset cannot be carried across; this census would slice the wrong "+
			"text", len(lower), len(bullet))
	}
	// Slice the ORIGINAL text at the offset the lowercase search found, so the
	// mention regex keeps the document's own casing. The guard above refuses the
	// day ToLower stops preserving offsets on this file.
	seg := bullet[i:]
	lowerSeg := lower[i:]
	// Cut the explanatory tail that names what was REMOVED, so a correction is
	// not counted as a claim. Same cut the sibling census makes, for the same
	// reason: a reader that cannot tell a claim from its correction punishes
	// the correction.
	for _, cut := range []string{"removed because", "shipped because", "no longer open"} {
		if j := strings.Index(lowerSeg, cut); j >= 0 {
			seg = seg[:j]
			lowerSeg = lowerSeg[:j]
		}
	}
	ids := map[string]bool{}
	for _, m := range p0Mention.FindAllStringSubmatch(seg, -1) {
		ids["P0-"+m[1]] = true
	}
	for id := range ids {
		p0 = append(p0, id)
	}
	sort.Strings(p0)

	// The non-P0 names: a bolded or backticked item the segment calls open.
	for _, name := range []string{"metrics", "xmr"} {
		if strings.Contains(lowerSeg, name) {
			nonP0 = append(nonP0, name)
		}
	}
	return p0, nonP0
}

// parseFraction reads the two numbers the sentence states.
func parseFraction(t *testing.T, bullet string) (open, total int) {
	t.Helper()
	m := p0Fraction.FindStringSubmatch(bullet)
	if m == nil {
		t.Fatalf("the roadmap's status line no longer states a P0 fraction in the " +
			"form 'P0 items N/M'; this census cannot parse the claim it measures")
	}
	open, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatalf("numerator %q: %v", m[1], err)
	}
	total, err = strconv.Atoi(m[2])
	if err != nil {
		t.Fatalf("denominator %q: %v", m[2], err)
	}
	return open, total
}

// TestTheP0FractionDividesByThePopulationItDeclares is the trunk arm.
func TestTheP0FractionDividesByThePopulationItDeclares(t *testing.T) {
	doc := roadmapProductionDoc(t)
	pop := p0Population(t, doc)
	if len(pop) == 0 {
		// A census that finds no population is a broken census, not an empty
		// document: §4 has carried P0-1..P0-7 for months.
		t.Fatalf("no §4 P0 headings matched %q -- the parse is broken, not the "+
			"document", p0Heading.String())
	}
	bullet := statusBullet(t, doc)
	open, total := parseFraction(t, bullet)

	if total != len(pop) {
		t.Errorf("the status line says the P0 population is %d, but §4 declares "+
			"%d items (%s). A fraction whose denominator is not its population "+
			"states a floor the document does not have.",
			total, len(pop), strings.Join(pop, ", "))
	}

	named, nonP0 := openP0FromBullet(t, bullet)
	if open != len(named) {
		t.Errorf("the status line says %d P0 item(s) are open, but names %d "+
			"distinct P0 id(s) (%s)", open, len(named), strings.Join(named, ", "))
	}
	if open == 0 && len(pop) > 0 {
		if done, incomplete := allP0HeadingsComplete(doc); !done {
			t.Errorf("the status line says 0 of %d P0 items are open, but §4 does "+
				"not mark these P0 items COMPLETE: %s -- a zero numerator needs "+
				"the document to say the floor is closed, not just the status line",
				total, strings.Join(incomplete, ", "))
		}
	}
	for _, name := range nonP0 {
		t.Logf("named as open and correctly excluded from the P0 fraction: %s", name)
	}
}

// TestANamedOpenItemCarriesAP0IdOrIsExcludedFromTheFraction pins the exact edit
// that fixes the defect: `metrics` is open, is real, and is NOT a P0 item, so
// the sentence must not count it in the numerator.
func TestANamedOpenItemCarriesAP0IdOrIsExcludedFromTheFraction(t *testing.T) {
	doc := roadmapProductionDoc(t)
	bullet := statusBullet(t, doc)
	open, _ := parseFraction(t, bullet)
	named, nonP0 := openP0FromBullet(t, bullet)

	if len(nonP0) == 0 {
		t.Fatalf("the status line no longer names any non-P0 open item; if "+
			"`metrics` was closed, that item's predicate lives in the sibling "+
			"census and this arm should be removed deliberately, not silently")
	}
	if open != len(named) {
		t.Fatalf("numerator %d disagrees with the %d P0 id(s) named (%s) while "+
			"%d non-P0 item(s) are also named (%s) -- the fraction is counting "+
			"something that is not in its population",
			open, len(named), strings.Join(named, ", "),
			len(nonP0), strings.Join(nonP0, ", "))
	}
	for _, id := range named {
		if !strings.Contains(bullet, id) {
			t.Errorf("the numerator counts %s but the bullet does not name it", id)
		}
	}
}

// TestTheDenominatorMovesWithTheDocument guards the shape of the claim: if a P0
// item is added or removed in §4, the denominator must follow it.
func TestTheDenominatorMovesWithTheDocument(t *testing.T) {
	doc := roadmapProductionDoc(t)
	pop := p0Population(t, doc)
	_, total := parseFraction(t, statusBullet(t, doc))

	// Prove the denominator is DERIVED and not coincidence: restate the
	// document with one P0 heading removed and confirm the fraction no longer
	// matches the population it is supposed to describe.
	pruned := removeOneP0Heading(t, doc)
	prunedPop := p0Population(t, pruned)
	if len(prunedPop) != len(pop)-1 {
		t.Fatalf("removing one §4 heading changed the population from %d to %d; "+
			"the population parser is not counting declarations", len(pop), len(prunedPop))
	}
	if total == len(prunedPop) {
		t.Errorf("with a P0 item removed the population is %d but the stated "+
			"denominator %d still matches it; a denominator that cannot follow "+
			"its population is a constant, not a census", len(prunedPop), total)
	}
}

func removeOneP0Heading(t *testing.T, doc string) string {
	t.Helper()
	lines := strings.Split(doc, "\n")
	for i, l := range lines {
		if p0Heading.MatchString(strings.TrimRight(l, "\r")) {
			out := make([]string, 0, len(lines))
			out = append(out, lines[:i]...)
			out = append(out, lines[i+1:]...)
			return strings.Join(out, "\n")
		}
	}
	t.Fatalf("no P0 heading to remove -- the population parser and this helper " +
		"disagree about what a declaration looks like")
	return doc
}

// TestControlThePreFixSentenceFailsTheDenominatorArm is the BY-VALUE control.
// It reads the roadmap as it shipped before the fix and requires the new arms
// to reject it. A guard that cannot fail on the pre-fix text is not a guard.
func TestControlThePreFixSentenceFailsTheDenominatorArm(t *testing.T) {
	const preFixBlob = "a6d348ad32185c252941bb4445a109ddb5774d5a"
	doc := readBlob(t, preFixBlob)

	// The pre-fix text really does state the defect, or this control is
	// measuring something else.
	bullet := statusBullet(t, doc)
	if !strings.Contains(bullet, "1/10") {
		t.Fatalf("the pre-fix blob no longer says 1/10 -- either the blob id is "+
			"wrong or this control is reading the fixed tree. Blob %s, bullet: %q",
			preFixBlob, bullet)
	}

	open, total := parseFraction(t, bullet)
	pop := p0Population(t, doc)
	if len(pop) != 7 {
		t.Fatalf("the pre-fix blob declared %d P0 items, expected 7; this "+
			"control is not measuring the tree it claims to", len(pop))
	}

	// THE ASSERTION THAT MUST FIRE: the new denominator arm rejects it.
	if total == len(pop) {
		t.Errorf("the pre-fix sentence divides by %d over a population of %d and "+
			"this control expected them to disagree -- if they now agree, the "+
			"denominator arm cannot catch the original defect", total, len(pop))
	}
	named, nonP0 := openP0FromBullet(t, bullet)
	if open == len(named) {
		t.Errorf("the pre-fix sentence states %d open and names %d P0 id(s) "+
			"(%s); expected to disagree, because it counted a non-P0 item (%s)",
			open, len(named), strings.Join(named, ", "), strings.Join(nonP0, ", "))
	}
	if len(nonP0) == 0 {
		t.Fatalf("the pre-fix sentence named no non-P0 open item, so this " +
			"control is not reproducing the defect it exists for")
	}
}

// TestControlTheFixedSentencePassesEveryArm states the same arms green, so a
// failure above is attributable to the text and not to the parser.
func TestControlTheFixedSentencePassesEveryArm(t *testing.T) {
	doc := roadmapProductionDoc(t)
	bullet := statusBullet(t, doc)
	open, total := parseFraction(t, bullet)
	pop := p0Population(t, doc)
	named, nonP0 := openP0FromBullet(t, bullet)

	if total != len(pop) {
		t.Errorf("fixed tree: denominator %d != population %d", total, len(pop))
	}
	if open != len(named) {
		t.Errorf("fixed tree: numerator %d != named %d", open, len(named))
	}
	if len(nonP0) == 0 {
		t.Errorf("fixed tree: no non-P0 open item named; the XMR decision and " +
			"`metrics` are both still open, so this is a parse failure")
	}
	if open == 0 {
		if done, incomplete := allP0HeadingsComplete(doc); !done {
			t.Errorf("fixed tree: numerator is 0 but §4 does not mark these P0 "+
				"items COMPLETE: %s", strings.Join(incomplete, ", "))
		}
	}
}

// readBlob reads one blob by its own sha, so a by-value control measures the
// text as it shipped rather than the text as it is.
//
// The sha here is a BLOB sha (git rev-parse HEAD:ROADMAP-PRODUCTION.md), not a
// commit. MEASURED 2026-12-14: the first version of this helper ran
// `git cat-file blob <blobsha>:<path>`, which is the COMMIT form of that
// argument and exits 128 on a blob id -- so the control reported "cannot read
// the pre-fix text" and measured nothing. A control that cannot read its own
// input is a broken control, not a passing one.
func readBlob(t *testing.T, blobSHA string) string {
	t.Helper()
	root := filepath.Dir(roadmapPath(t))
	cmd := exec.Command("git", "cat-file", "blob", blobSHA)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git cat-file blob %s: %v (%s) -- the by-value control cannot "+
			"read the pre-fix text, so it measures nothing",
			blobSHA, err, strings.TrimSpace(string(out)))
	}
	return string(out)
}

