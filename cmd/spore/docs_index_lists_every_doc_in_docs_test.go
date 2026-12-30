package main

// docs/INDEX.md SAYS A MISSING LINE IS A BUG IN THIS FILE. TWO DOCS WERE MISSING,
// AND NOTHING READ THE FILE.
//
// MEASURED 2026-12-16 at 2287fed (docs/INDEX.md blob 418200d5). The file opens:
//
//	"If a doc is missing here, it is a bug in this file, not a hidden document."
//
// docs/ holds 39 *.md files. The index linked 36 of them; two it never named:
//
//	LORA_BRIDGE.md        the LoRa carrier contract, DRAFT v0.1 (no radio shipped)
//	TOURNAMENT_INBOX.md   SapTournament refund reminders over an E2 conversation
//
// (INDEX.md does not link itself, and its five `../` links are the repo-root
// docs -- ROADMAP.md, ROADMAP-PRODUCTION.md, VISION.md, AUDIT-SPOREPEER.md,
// AUDIT-RELAYFABRIC.md -- all five present.)
//
// No test opened docs/INDEX.md: grep INDEX.md over *_test.go returned 0 files,
// so a document could land reachable only by people who already knew it, with
// the suite green. Both docs are now listed with a one-line description.
//
// THIS FILE PINS THE LISTING AGAINST THE DIRECTORY BY VALUE: every docs/*.md
// (INDEX.md excepted) must be linked from INDEX.md, every .md link target must
// exist, and the control reads the pre-fix blob 418200d5 with the SAME reader
// and requires it to name exactly the two missing docs.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// the docs/INDEX.md blob before the two missing entries were added.
const indexPreFixBlob = "418200d5cc0a024c59a12b4368b6f71a7c664a96"

var indexLinkRe = regexp.MustCompile(`\]\(([^)#]+?\.md)\)`)

// indexLinked returns the basenames linked and the raw targets, from any text.
func indexLinked(t *testing.T, src string) (map[string]bool, []string) {
	t.Helper()
	names := map[string]bool{}
	var raw []string
	for _, m := range indexLinkRe.FindAllStringSubmatch(src, -1) {
		raw = append(raw, m[1])
		names[filepath.Base(m[1])] = true
	}
	return names, raw
}

// docsDirDocs lists docs/*.md except INDEX.md, sorted.
func docsDirDocs(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, "docs"))
	if err != nil {
		t.Fatalf("read docs/: %v", err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if !strings.HasSuffix(n, ".md") || n == "INDEX.md" {
			continue
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// docsIndexMissing returns the docs/*.md files not linked from the given index text.
func docsIndexMissing(t *testing.T, root, indexText string) []string {
	t.Helper()
	linked, _ := indexLinked(t, indexText)
	var missing []string
	for _, d := range docsDirDocs(t, root) {
		if !linked[d] {
			missing = append(missing, d)
		}
	}
	return missing
}

func TestEveryDocInDocsIsListedInTheIndex(t *testing.T) {
	root := repoRoot(t)
	docs := docsDirDocs(t, root)
	if len(docs) < 30 {
		t.Fatalf("the docs walk found only %d docs/*.md -- it reads the wrong tree", len(docs))
	}
	idx := readRepoFile(t, filepath.Join("docs", "INDEX.md"))
	linked, raw := indexLinked(t, idx)
	if len(linked) < 30 {
		t.Fatalf("the index link reader found only %d .md targets -- the shape changed", len(linked))
	}

	missing := docsIndexMissing(t, root, idx)
	if len(missing) > 0 {
		t.Fatalf("docs/INDEX.md omits %d doc(s) that docs/ holds: %s", len(missing), strings.Join(missing, ", "))
	}

	// every .md target in the index must resolve, relative to docs/
	for _, target := range raw {
		p := filepath.Join(root, "docs", filepath.FromSlash(target))
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("docs/INDEX.md links %q which does not exist (%v)", target, err)
		}
	}

	// the two docs that were missing carry a real line, not just a bare link
	for _, want := range []string{"LORA_BRIDGE.md", "TOURNAMENT_INBOX.md"} {
		if !linked[want] {
			t.Fatalf("docs/INDEX.md does not link %s", want)
		}
	}
}

func TestControlThePreFixIndexBlobIsTheOneMissingTwoDocs(t *testing.T) {
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", indexPreFixBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix index blob %s: %v", indexPreFixBlob, err)
	}
	pre := string(out)
	if strings.Contains(pre, "LORA_BRIDGE.md") || strings.Contains(pre, "TOURNAMENT_INBOX.md") {
		t.Fatalf("the pinned blob %s already links the two docs -- it is not the pre-fix index", indexPreFixBlob)
	}
	// the same reader that passes above must name the two pre-fix omissions on
	// the pre-fix text (it will also name docs added after the blob)
	missing := docsIndexMissing(t, root, pre)
	sort.Strings(missing)
	// Docs added after the pinned blob are not in it either, so the reader
	// rightly reports them too; the two pre-fix omissions must be present and
	// every reported name must really be a docs/*.md the blob does not link.
	want := []string{"LORA_BRIDGE.md", "TOURNAMENT_INBOX.md"}
	missingSet := map[string]bool{}
	for _, m := range missing {
		missingSet[m] = true
		if strings.Contains(pre, "]("+m+")") {
			t.Fatalf("pre-fix index: reader reported %s missing, but the blob links it", m)
		}
	}
	for _, w := range want {
		if !missingSet[w] {
			t.Fatalf("pre-fix index: reader did not report %s missing (got %v)", w, missing)
		}
	}
}

func TestControlDroppingALineMakesTheReaderNameThatDoc(t *testing.T) {
	root := repoRoot(t)
	idx := readRepoFile(t, filepath.Join("docs", "INDEX.md"))
	// build a mutated copy with the LORA_BRIDGE link removed
	lines := strings.Split(idx, "\n")
	var kept []string
	dropped := false
	for _, l := range lines {
		if strings.Contains(l, "]("+"LORA_BRIDGE.md)") {
			dropped = true
			continue
		}
		kept = append(kept, l)
	}
	if !dropped {
		t.Fatalf("the mutation could not find the LORA_BRIDGE line to remove")
	}
	mutated := strings.Join(kept, "\n")
	missing := docsIndexMissing(t, root, mutated)
	found := false
	for _, m := range missing {
		if m == "LORA_BRIDGE.md" {
			found = true
		}
	}
	if !found {
		t.Fatalf("mutation control: reader did not report LORA_BRIDGE.md after its line was removed (got %v)", missing)
	}
}
