package main

// THE ROADMAP CITED "40 ENFORCEMENT REFERENCES" FOR THE CHANNEL CAPS. NOTHING READS IT AND NOTHING DERIVES IT.
//
// MEASURED 2026-12-15 at 9f724dd: §10 says the channel box is shipped
// because it holds 9 `Max*` fields "with 40 enforcement references and
// doscost_test.go + load_caps_test.go policing them".
//
// The 9 fields hold. The 40 does not: no test read that number, and no
// counting method reproduces it against this tree. Measured on the same
// commit by value, over the non-test Go of internal/channel:
//
//	selector uses `.MaxX`           63   <- what the doc now states
//	any mention of the 9 names     103
//	lines mentioning a name         83
//	comparison lines                 32
//	distinct (func, cap) pairs       26
//
// The two test files the sentence names hold 18 and 41 mentions
// (59 together, not 40). A figure that no stated method reproduces is not a
// measurement, it is a number someone remembered.
//
// This file pins the re-derivable figure the doc now states, so the sentence
// is checked the way the other §10 counts are: the doc's number must equal
// the count derived here, and the pre-fix text must still carry the
// underivable 40.

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// : the whole pre-fix ROADMAP-PRODUCTION.md, pinned by object id.
const capsRefsPreFixBlob = "b2493e319db509a9c36473f9fbcdbb4505cda564"

var (
	capsFieldRe  = regexp.MustCompile(`(?m)^\s*(Max[A-Za-z0-9]+)\s+(int|time\.Duration)\s*$`)
	capsStatedRe = regexp.MustCompile(`with \*\*(\d+)\*\* selector references to those fields in the non-test Go of ` + "`internal/channel/`")
	capsOldRe    = regexp.MustCompile(`with (\d+) enforcement references`)
	capsFieldsRe = regexp.MustCompile(`(\d+) ` + "`Max\\*`" + ` fields`)
	capsNamesRe  = regexp.MustCompile(`fields\s*—\s*([^—]+?)\s*—\s*with`)
)

// capsFields reads the cap fields from channel.go by declaration shape, the
// same shape channelCapsAreShipped uses.
func capsFields(t *testing.T) []string {
	t.Helper()
	src := readRepoFile(t, filepath.Join("internal", "channel", "channel.go"))
	var names []string
	for _, line := range strings.Split(src, "\n") {
		code := line
		if i := strings.Index(code, "//"); i >= 0 {
			code = code[:i]
		}
		m := capsFieldRe.FindStringSubmatch(code)
		if m == nil {
			continue
		}
		names = append(names, m[1])
	}
	return names
}

// capsSelectorRefs counts selector uses `.MaxX` of the named caps in the
// non-test Go of internal/channel -- `c.MaxLines`, `cfg.MaxRooms`, and so on.
func capsSelectorRefs(t *testing.T, root string, names []string) int {
	t.Helper()
	alt := strings.Join(names, "|")
	re := regexp.MustCompile(`\.(?:` + alt + `)\b`)
	n := 0
	dir := filepath.Join(root, "internal", "channel")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		n += len(re.FindAll(b, -1))
	}
	return n
}

func roadmapJoined(t *testing.T) string {
	t.Helper()
	doc := readRepoFile(t, "ROADMAP-PRODUCTION.md")
	return strings.Join(strings.Fields(doc), " ")
}

func TestTheRoadmapCapsFigureIsTheCountDerivedHere(t *testing.T) {
	names := capsFields(t)
	if len(names) != 9 {
		t.Fatalf("channel.go declares %d cap fields, want 9: %v", len(names), names)
	}
	root := filepath.Dir(roadmapPath(t))
	got := capsSelectorRefs(t, root, names)
	if got <= 0 {
		t.Fatalf("the selector census read 0 references -- it walks the wrong tree or the wrong shape")
	}
	joined := roadmapJoined(t)
	m := capsStatedRe.FindStringSubmatch(joined)
	if m == nil {
		t.Fatalf("the roadmap no longer states the selector-reference figure; the guard has nothing to read")
	}
	stated, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatalf("stated figure %q is not a number", m[1])
	}
	if stated != got {
		t.Fatalf("roadmap states %d selector references, the tree holds %d", stated, got)
	}
}

func TestTheRoadmapCapsSentenceStillNamesTheNineFields(t *testing.T) {
	names := capsFields(t)
	joined := roadmapJoined(t)
	fm := capsFieldsRe.FindStringSubmatch(joined)
	if fm == nil {
		t.Fatalf("the roadmap no longer states how many `Max*` fields the channel box holds")
	}
	if fm[1] != strconv.Itoa(len(names)) {
		t.Fatalf("roadmap states %s `Max*` fields, the tree declares %d", fm[1], len(names))
	}
	nm := capsNamesRe.FindStringSubmatch(joined)
	if nm == nil {
		t.Fatalf("the roadmap no longer lists the field names")
	}
	listed := strings.Split(strings.TrimSpace(nm[1]), ",")
	seen := map[string]bool{}
	for _, l := range listed {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if seen[l] {
			t.Fatalf("field %s listed twice", l)
		}
		seen[l] = true
	}
	for _, n := range names {
		if !seen[n] {
			t.Fatalf("the roadmap lists the fields but omits %s declared in channel.go", n)
		}
	}
	if len(seen) != len(names) {
		t.Fatalf("the roadmap lists %d names, channel.go declares %d", len(seen), len(names))
	}
}

func TestTheCapsCensusSeesADeletedReference(t *testing.T) {
	names := capsFields(t)
	root := filepath.Dir(roadmapPath(t))
	base := capsSelectorRefs(t, root, names)
	// Removing one cap name from the population must move the census: a
	// counter that returns a constant is not reading the tree.
	drop := capsSelectorRefs(t, root, names[:len(names)-1])
	if drop == base {
		t.Fatalf("dropping %s from the census left the count at %d -- the reader is not reading", names[len(names)-1], base)
	}
	if drop > base {
		t.Fatalf("dropping a cap raised the count from %d to %d", base, drop)
	}
}

func TestTheRoadmapCapsSentenceNoLongerCarriesTheUnderivableFigure(t *testing.T) {
	joined := roadmapJoined(t)
	if m := capsOldRe.FindStringSubmatch(joined); m != nil {
		t.Fatalf("the roadmap still states %s enforcement references, a number no stated method reproduces", m[1])
	}
}

func TestControlThePreFixCapsSentenceCarriedTheUnderivableForty(t *testing.T) {
	pre := readBlob(t, capsRefsPreFixBlob)
	joined := strings.Join(strings.Fields(pre), " ")
	m := capsOldRe.FindStringSubmatch(joined)
	if m == nil {
		t.Fatalf("the pre-fix blob does not carry the enforcement-references figure -- the control reads the wrong text")
	}
	if m[1] != "40" {
		t.Fatalf("the pre-fix blob states %s, not 40", m[1])
	}
	if capsStatedRe.MatchString(joined) {
		t.Fatalf("the pre-fix blob already carries the selector-reference figure; the control measures nothing")
	}
	// By value: the pre-fix 40 is not the selector count this tree derives.
	root := filepath.Dir(roadmapPath(t))
	got := capsSelectorRefs(t, root, capsFields(t))
	if got == 40 {
		t.Fatalf("the selector census happened to equal 40 on this tree; the control cannot tell defect from fix")
	}
}

func TestTheRoadmapCapsFigureRejectsAStaleNumber(t *testing.T) {
	root := filepath.Dir(roadmapPath(t))
	got := capsSelectorRefs(t, root, capsFields(t))
	joined := roadmapJoined(t)
	wrong := strings.Replace(joined, strconv.Itoa(got)+"** selector references", strconv.Itoa(got+1)+"** selector references", 1)
	if wrong == joined {
		t.Fatalf("the mutation did not change the text -- the control is vacuous")
	}
	if capsStatedRe.MatchString(wrong) {
		m := capsStatedRe.FindStringSubmatch(wrong)
		if m[1] == strconv.Itoa(got) {
			t.Fatalf("a mutated figure of %s still equals %d", m[1], got)
		}
	}
}
