package main

// THREE DOCS SAID "CI" VERIFIES THE COMMIT CITATIONS. NO WORKFLOW DOES.
//
// MEASURED 2026-12-16 at 40c79bb. `.github/workflows/` holds one file,
// release.yml, and grep for doc-refs / verify_doc_refs in it returns 0. The
// last workflow that ran the checker was deleted on 2026-10-06 by a969fb5
// ("chore(ci): delete every GitHub Actions workflow"). What actually runs it is
// the LOCAL gate suite: scripts/gates.sh calls verify_doc_refs.sh, and
// lefthook.yml's pre-push hook runs scripts/gates.sh. So the pin is enforced on
// push from a developer's tree, and on NO server.
//
// The three sentences that said otherwise (pre-fix blobs pinned below):
//
//   AUDIT-SPOREPEER.md  "This document's own commit citations are verified by
//                        CI via the doc-refs action (`docs/refs.yml`)."
//   ROADMAP.md          "enforced by the doc-refs CI check."
//   docs/INDEX.md       "docs whose commit-hash citations CI verifies."
//
// No test read any of them: grep doc-refs / refs.yml over *_test.go = 0 files.
//
// THIS FILE PINS
//   1. the derived fact the sentence must agree with: 0 workflows reference
//      doc-refs, and >=1 workflow file exists (so a broken directory walk
//      cannot make the zero vacuous);
//   2. the gate that does run it: scripts/gates.sh calls verify_doc_refs.sh and
//      lefthook.yml's pre-push runs scripts/gates.sh;
//   3. the three docs carry no CI-claim line (a line with \bCI\b beside a
//      doc-refs / refs.yml / citation word) and each names scripts/gates.sh;
//   4. by-value control: the same reader over the pre-fix blobs finds the
//      claim in all three;
//   5. mutation control: inject the claim into a temp string, the reader flags
//      it.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	auditCIpreFixBlob   = "12e52f065dfabea00d30479a5738d03a2ae571a5" // AUDIT-SPOREPEER.md at 40c79bb
	roadmapCIpreFixBlob = "c706ae5d8840fdc67621cf8de7bbbdaf67183730" // ROADMAP.md at 40c79bb
	indexCIpreFixBlob   = "9ff78fa8f92bae4ad11947ab314e0222a735f4a7" // docs/INDEX.md at 40c79bb
)

var (
	ciWordRe      = regexp.MustCompile(`\bCI\b`)
	ciClaimTopic  = regexp.MustCompile(`doc-refs|refs\.yml|citation`)
	docRefsRefRe  = regexp.MustCompile(`doc-refs|verify_doc_refs`)
	workflowExtRe = regexp.MustCompile(`\.(yml|yaml)$`)
)

// ciClaimLines returns the 1-based line numbers that read like "CI verifies the
// commit citations": the line has the word CI AND a doc-refs / refs.yml /
// citation word.
func ciClaimLines(text string) []int {
	var out []int
	for i, line := range strings.Split(text, "\n") {
		if ciWordRe.MatchString(line) && ciClaimTopic.MatchString(line) {
			out = append(out, i+1)
		}
	}
	return out
}

// workflowsRunningDocRefs lists the tracked-or-not workflow files that mention
// doc-refs or verify_doc_refs, plus the total number of workflow files seen.
func workflowsRunningDocRefs(t *testing.T, root string) (hits []string, total int) {
	t.Helper()
	dir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, e := range entries {
		if e.IsDir() || !workflowExtRe.MatchString(e.Name()) {
			continue
		}
		total++
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		if docRefsRefRe.Match(b) {
			hits = append(hits, e.Name())
		}
	}
	return hits, total
}

// blobAt reads a blob from the repo's object store by full sha.
func blobAt(t *testing.T, root, sha string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", sha).Output()
	if err != nil {
		t.Fatalf("git cat-file blob %s: %v", sha, err)
	}
	return string(out)
}

func TestNoWorkflowRunsTheDocRefsCheckerAndTheLocalGateDoes(t *testing.T) {
	root := repoRoot(t)

	hits, total := workflowsRunningDocRefs(t, root)
	if total == 0 {
		t.Fatalf("found 0 workflow files under .github/workflows - the walk is broken, not the fact")
	}
	if len(hits) != 0 {
		t.Fatalf("a workflow now runs doc-refs (%v); the docs may say CI again", hits)
	}

	gates := readRepoFile(t, filepath.Join("scripts", "gates.sh"))
	if !strings.Contains(gates, "verify_doc_refs.sh") {
		t.Fatalf("scripts/gates.sh does not call verify_doc_refs.sh - the local gate the docs now name is gone")
	}

	lefthook := readRepoFile(t, "lefthook.yml")
	if !strings.Contains(lefthook, "scripts/gates.sh") {
		t.Fatalf("lefthook.yml does not run scripts/gates.sh - the pre-push claim in the docs would be false")
	}

	// the manifest itself must still be non-empty (the checker fails on an empty one)
	manifest := readRepoFile(t, filepath.Join("docs", "refs.yml"))
	if !strings.Contains(manifest, "AUDIT-SPOREPEER.md") {
		t.Fatalf("docs/refs.yml no longer lists AUDIT-SPOREPEER.md")
	}
}

func TestNoDocClaimsCIVerifiesItsCitations(t *testing.T) {
	docs := []string{"AUDIT-SPOREPEER.md", "ROADMAP.md", filepath.Join("docs", "INDEX.md")}
	for _, d := range docs {
		text := readRepoFile(t, d)
		if l := ciClaimLines(text); len(l) > 0 {
			t.Fatalf("%s still claims CI verifies its citations at line(s) %v", d, l)
		}
		if !strings.Contains(text, "scripts/gates.sh") {
			t.Fatalf("%s does not name scripts/gates.sh as the gate that runs doc-refs", d)
		}
	}
}

func TestThePreFixBlobsCarryTheCIClaimByValue(t *testing.T) {
	root := repoRoot(t)
	cases := []struct {
		name string
		blob string
		want int
	}{
		{"AUDIT-SPOREPEER.md", auditCIpreFixBlob, 1},
		{"ROADMAP.md", roadmapCIpreFixBlob, 1},
		{"docs/INDEX.md", indexCIpreFixBlob, 1},
	}
	for _, c := range cases {
		got := ciClaimLines(blobAt(t, root, c.blob))
		if len(got) != c.want {
			t.Fatalf("pre-fix %s: reader found %d CI-claim line(s), want %d - the control is vacuous", c.name, len(got), c.want)
		}
	}
}

func TestTheCIClaimReaderFiresOnAnInjectedClaim(t *testing.T) {
	clean := "See scripts/gates.sh. No GitHub Actions workflow runs it.\n"
	if l := ciClaimLines(clean); len(l) != 0 {
		t.Fatalf("reader fired on clean text at %v", l)
	}
	mutated := clean + "These citations are verified by CI.\n"
	if l := ciClaimLines(mutated); len(l) != 1 {
		t.Fatalf("reader missed an injected claim: %v", l)
	}
}
