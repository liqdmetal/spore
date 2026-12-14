package main

// Product bar 5 states a COUNT and then ENUMERATES what it counted. The two
// disagreed by one, and nothing read either of them.
//
// THE DEFECT, MEASURED 2026-12-13 at a7436f8
// -----------------------------------------
// ROADMAP-PRODUCTION.md bar 5 read:
//
//   MEASURED 2026-12-08 at `e0fe3fd`: all ten production `"listen"` registrations
//   default to `127.0.0.1` (8099, 8555, 19191, 19192 x2, 19292 x2, 19300, 20219)
//
// Count the list: 1 + 1 + 1 + 2 + 2 + 1 + 1 = NINE. The sentence claims ten and
// enumerates nine, in the same parenthesis, in the sentence that exists to prove
// the count. The missing entry is the SECOND `19191` site:
//
//   cmd/spore/doctorcmd.go:281   fs.String("listen", "127.0.0.1:19191", "bind address to evaluate")
//   cmd/spore/main.go:336        fs.String("listen", "127.0.0.1:19191", "mailbox listen address ...")
//
// The pin beside this file (`listen_defaults_census_test.go`) was RIGHT and has
// been right throughout: its AST census finds ten registrations, and its own
// docstring lists them correctly as "`127.0.0.1:8099, :8555, :19191 x2, :19192
// x2, :19292 x2, :19300, :20219`" -- with the x2. So the tree, the census, the
// pinned constant and the pin's prose all agreed on ten, and the roadmap's
// enumeration agreed with nothing. A reader checking bar 5 the documented way --
// walk the list -- reached nine and had to decide whether the count or the list
// was wrong. Nothing told them, because nothing parsed the list.
//
// WHY THIS SHAPE KEEPS RECURRING ON THIS LANE: the same file already had a
// figure that was "the number of FILES in cmd/spore containing a gate call
// rather than the number of sites" (bar 1) and a port count published as a site
// count. This one is smaller and duller -- an enumeration that lost an item --
// but it is the same failure: a prose figure with no instrument behind it.
//
// WHAT THIS PINS
// --------------
// Three things, because the defect is the gap between them:
//   1. the number the sentence STATES equals the sum of the numbers it LISTS;
//   2. that number equals what the AST census FINDS in the package;
//   3. every port in the list is a port the census actually found, so the list
//      cannot be corrected by inventing an entry to reach the total.
//
// THE CONTROL IS BY VALUE on pre-fix blob bdb7a425, the roadmap as it stood
// before this fix. The same parser runs over it and must report the mismatch --
// stated ten, listed nine. A control that merely asserted "the old text has ten
// in it" would pass on a document that says ten twice and lists nine twice.
//
// NOT CLAIMED: that this makes bar 5 true. The DEFAULT posture is what the
// census checks; the residual (sender pinning unarmed by default, the opt-in
// path) is unchanged by a corrected count, and bar 5 stays open.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// numberWords maps the spelled-out counts this document uses to their values.
// Only what the document actually says is covered; an unknown word is reported
// rather than guessed at, because a silent zero is how a count becomes a claim.
var numberWords = map[string]int{
	"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
	"seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
	"thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16,
}

// listenBar5Re finds the bar-5 sentence's own claim: the count word and the
// parenthesised enumeration that is supposed to justify it.
var listenBar5Re = regexp.MustCompile(
	`all (\w+) production \x60"listen"\x60 registrations default to \x60([0-9.]+)\x60\s*\(([^)]*)\)`)

// listenPortItemRe parses one enumeration item: "19292" or "19292 x2".
var listenPortItemRe = regexp.MustCompile(`^(\d+)(?:\s*x(\d+))?$`)

// listenEnumeration is the parsed claim: the stated total, the listed total, and
// the ports with their multiplicity.
type listenEnumeration struct {
	stated  int
	listed  int
	ports   map[string]int // port -> how many registrations
	items   []string       // the raw items, for a readable failure
	unknown []string       // items that did not parse
}

// parseListenEnumeration reads one bar-5 sentence. Pure, so the control can hand
// it the retired text and require the same verdict.
func parseListenEnumeration(doc string) (listenEnumeration, error) {
	line := ""
	for _, l := range strings.Split(doc, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "5. **") {
			line = l
			break
		}
	}
	if line == "" {
		return listenEnumeration{}, fmt.Errorf(
			"no bar-5 line: the census is reading a document that does not state bar 5, " +
				"so a green here would measure nothing")
	}
	m := listenBar5Re.FindStringSubmatch(line)
	if m == nil {
		return listenEnumeration{}, fmt.Errorf(
			"bar 5 states no '(N) production \"listen\" registrations default to X (...)' claim: %q",
			truncateForReport(line, 200))
	}
	out := listenEnumeration{ports: map[string]int{}}
	word := strings.ToLower(m[1])
	if n, ok := numberWords[word]; ok {
		out.stated = n
	} else if n, err := strconv.Atoi(word); err == nil {
		out.stated = n
	} else {
		return out, fmt.Errorf("bar 5 states the count as %q, which this census cannot read",
			m[1])
	}
	for _, raw := range strings.Split(m[3], ",") {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		out.items = append(out.items, item)
		mm := listenPortItemRe.FindStringSubmatch(item)
		if mm == nil {
			out.unknown = append(out.unknown, item)
			continue
		}
		n := 1
		if mm[2] != "" {
			n, _ = strconv.Atoi(mm[2])
		}
		out.ports[mm[1]] += n
		out.listed += n
	}
	return out, nil
}

// truncateForReport keeps a failure message readable without pasting a paragraph.
func truncateForReport(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// portOf returns the port of a "host:port" default, or "" when it has none.
func portOf(defaultAddr string) string {
	i := strings.LastIndex(defaultAddr, ":")
	if i < 0 {
		return ""
	}
	return defaultAddr[i+1:]
}

// THE GUARD: the number bar 5 states, the number it lists, and the number the
// package holds are one number.
func TestBar5ListenCountMatchesItsOwnEnumeration(t *testing.T) {
	root := repoRoot(t)
	doc := readFileString(t, filepath.Join(root, "ROADMAP-PRODUCTION.md"))

	claim, err := parseListenEnumeration(doc)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if len(claim.unknown) > 0 {
		t.Fatalf("bar 5 lists %d item(s) this census cannot read (%s), so the total "+
			"it states cannot be checked", len(claim.unknown),
			strings.Join(claim.unknown, ", "))
	}
	if claim.stated != claim.listed {
		t.Fatalf("bar 5 states %d `\"listen\"` registrations and lists %d: "+
			"the sentence claims a count and then enumerates a different one, in the "+
			"same parenthesis, so a reader walking the list lands on %d. "+
			"items: %s",
			claim.stated, claim.listed, claim.listed, strings.Join(claim.items, ", "))
	}

	sites := censusListenDefaults(t)
	if len(sites) != claim.stated {
		t.Fatalf("bar 5 states %d registrations and the census finds %d in cmd/spore; "+
			"the sentence outlived the tree it counts", claim.stated, len(sites))
	}

	censusPorts := map[string]int{}
	for _, s := range sites {
		censusPorts[portOf(s.default_)]++
	}
	var mismatches []string
	for _, port := range sortedPorts(claim.ports) {
		if censusPorts[port] != claim.ports[port] {
			mismatches = append(mismatches, fmt.Sprintf(":%s listed x%d, census has x%d",
				port, claim.ports[port], censusPorts[port]))
		}
	}
	if len(mismatches) > 0 {
		t.Fatalf("bar 5's enumeration names ports the census does not find as stated, "+
			"so the list was not corrected from the tree: %s",
			strings.Join(mismatches, "; "))
	}
}

// sortedPorts keeps failure messages deterministic.
func sortedPorts(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// THE CONTROL: by value on the roadmap as it stood before this fix. The same
// parser must report the mismatch there, or the guard above is measuring
// something other than the defect.
func TestControlThePreFixBar5EnumerationIsShortByOne(t *testing.T) {
	const preFixBlob = "bdb7a4256eae1e9fdf4dfb07d45c91add62f8968"

	do := exec.Command("git", "cat-file", "blob", preFixBlob)
	do.Dir = repoRoot(t)
	out, err := do.Output()
	if err != nil {
		t.Fatalf("the pre-fix roadmap blob %q is unreadable, so the control cannot "+
			"run: %v", preFixBlob, err)
	}

	claim, err := parseListenEnumeration(string(out))
	if err != nil {
		t.Fatalf("the pre-fix document does not parse, so this control is not "+
			"measuring the defect: %v", err)
	}
	if claim.stated != 10 {
		t.Fatalf("the pre-fix document states %d, but the defect is stated-ten-listed-nine; "+
			"this control is not looking at the text it claims to", claim.stated)
	}
	if claim.listed != 9 {
		t.Fatalf("the pre-fix enumeration lists %d, not 9, so the defect was not where "+
			"this pin says it was", claim.listed)
	}
	if claim.stated == claim.listed {
		t.Fatalf("the parser finds the pre-fix sentence self-consistent, so the guard " +
			"above cannot fail on the defect it was written for")
	}

	// And the second half: the pre-fix LIST disagrees with the census, which is
	// what makes it a wrong enumeration rather than a debated total.
	if claim.ports["19191"] != 1 {
		t.Fatalf("the pre-fix list names :19191 x%d, expected x1 (the site the fix "+
			"restored)", claim.ports["19191"])
	}
	sites := censusListenDefaults(t)
	census19191 := 0
	for _, s := range sites {
		if portOf(s.default_) == "19191" {
			census19191++
		}
	}
	if census19191 != 2 {
		t.Fatalf("the census finds :19191 x%d; the control's premise is that there "+
			"are two (doctorcmd.go:281 and main.go:336)", census19191)
	}
	if claim.ports["19191"] == census19191 {
		t.Fatalf("the pre-fix list already agrees with the census on :19191, so the " +
			"missing entry was not the defect")
	}
}

// readFileString keeps the failure message about the file, not about the error.
func readFileString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}
