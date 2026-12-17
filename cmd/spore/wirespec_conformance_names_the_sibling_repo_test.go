package main

// WIRE_SPEC named a Rust test file this repository does not contain, and a conformance
// count no test derived.
//
// MEASURED 2026-12-16 at d3b6972. docs/WIRE_SPEC.md line 6-7 read:
//
//     Conformance tests: Go `internal/secure` `TestSpec*`; Rust `spore_peer.rs`
//     `spec_*`.
//
// and ROADMAP-PRODUCTION.md line 117 read:
//
//     - **Wire spec done:** docs/WIRE_SPEC.md + docs/interop-vectors.json, conformance
//       tests in Go and Rust.
//
// Measured by value: `git ls-files '*.rs'` = 5 files (two in solana-program, three in
// tools/iroh-carrier), none of them named spore_peer.rs; the string `spore_peer.rs`
// appears in this tree only inside docs. The Rust conformance tests do exist — in the
// SEPARATE liqdmetal/spore-peer repo (src/spore_peer.rs: spec_frame_vectors_match and
// spec_parse_fetch_response_vectors, both gated on a vectors_path() that skips when no
// spore checkout sits beside the crate). A reader following WIRE_SPEC from a checkout
// of THIS repo looks for spore_peer.rs, finds nothing, and is not told where it lives.
//
// The Go side is real in this tree: internal/secure/spec_conformance_test.go carries 4
// `func TestSpec*` tests (CanonicalVectors, EnvelopeV2Vector, PointerEnvelopeVector,
// SporePeerFrame). Nothing read the sentence saying so either: grep spore_peer.rs over
// *_test.go = 0 files before this pin.
//
// WHAT THIS FILE PINS
//   1. the Go conformance count in the sentence (4) equals the derived `^func TestSpec`
//      count in internal/secure/*_test.go, and the census saw >=1 (anti-vacuity);
//   2. the Rust crate is named as the SIBLING repo and as NOT VENDORED here, and the
//      derived census confirms 0 tracked spore_peer.rs (walking >=1 .rs files, so a
//      broken walk cannot read as "0");
//   3. the roadmap bullet carries the same two facts (sibling repo + 0 tracked);
//   4. by-value control on pre-fix blobs bb054528 (WIRE_SPEC) and d9d823f8 (ROADMAP):
//      the same reader flags both — no sibling wording, no stated Go count, and the
//      roadmap credits "Rust" as if the tests lived here;
//   5. mutation control: dropping the not-vendored phrase from the fixed text makes
//      the reader disagree.

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const (
	wireSpecPreFixBlob    = "bb054528e38c0eba8f7a6ef7fd8ba66b7010b197" // docs/WIRE_SPEC.md at d3b6972^
	roadmapWirePreFixBlob = "d9d823f8e5469bc0756cee46aff785b2f276a879" // ROADMAP-PRODUCTION.md at d3b6972^
)

var (
	// "…`TestSpec*` (4 tests in `spec_conformance_test.go`, this tree); …"
	wireGoCountRe = regexp.MustCompile(`TestSpec\*` + "`" + ` \((\d+) tests in ` + "`" + `spec_conformance_test\.go`)
	// a rust file named literally in the sentence
	wireRsNameRe = regexp.MustCompile("`?spore_peer\\.rs`?")
)

var wireRoadGoCountRe = regexp.MustCompile(`TestSpec\*` + "`" + `?,?\s*(\d+) tests`)

func wireSpecTestCount(t *testing.T, root string) int {
	t.Helper()
	dir := filepath.Join(root, "internal", "secure")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	re := regexp.MustCompile(`(?m)^func TestSpec[A-Za-z0-9_]*\(`)
	n := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		n += len(re.FindAll(b, -1))
	}
	return n
}

func wireRsCensus(t *testing.T, root string) (total, named int) {
	t.Helper()
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if info.Name() == ".git" || info.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(info.Name(), ".rs") {
			total++
			if info.Name() == "spore_peer.rs" {
				named++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return total, named
}

// wireClaimOk returns "" when the document states where the Rust conformance tests
// live and how many Go conformance tests this tree runs; otherwise it names why.
func wireClaimOk(text string, goCount, rsTotal, rsNamed int) string {
	flat := strings.Join(strings.Fields(text), " ")
	m := wireGoCountRe.FindStringSubmatch(flat)
	if m == nil {
		return "no Go conformance count (tests in spec_conformance_test.go) stated"
	}
	n, _ := strconv.Atoi(m[1])
	if n != goCount {
		return "stated Go conformance count " + m[1] + " != derived " + strconv.Itoa(goCount)
	}
	if goCount < 1 {
		return "derived Go conformance count is 0 — the census is blind"
	}
	if rsTotal < 1 {
		return "the .rs census walked no files — it cannot report 0 spore_peer.rs"
	}
	if rsNamed != 0 {
		return "tracked tree now carries spore_peer.rs; the sentence says it is not vendored"
	}
	if !strings.Contains(flat, "spore-peer") {
		return "does not name the sibling spore-peer repo"
	}
	if !strings.Contains(flat, "not vendored") && !strings.Contains(flat, "tracks 0") {
		return "does not say the Rust crate is absent from this repository"
	}
	return ""
}

func TestWireSpecConformanceSentenceMatchesTheTree(t *testing.T) {
	root := repoRoot(t)
	doc, err := os.ReadFile(filepath.Join(root, "docs", "WIRE_SPEC.md"))
	if err != nil {
		t.Fatalf("read docs/WIRE_SPEC.md: %v", err)
	}
	goCount := wireSpecTestCount(t, root)
	rsTotal, rsNamed := wireRsCensus(t, root)
	if why := wireClaimOk(string(doc), goCount, rsTotal, rsNamed); why != "" {
		t.Fatalf("docs/WIRE_SPEC.md conformance sentence: %s (go=%d rsTotal=%d rsNamed=%d)",
			why, goCount, rsTotal, rsNamed)
	}
	// the sentence is about the real file, not an unrelated string
	if !strings.Contains(string(doc), "spec_conformance_test.go") {
		t.Fatalf("the sentence no longer names spec_conformance_test.go")
	}
	// it must name where the Rust tests actually are
	if !strings.Contains(string(doc), "src/spore_peer.rs") {
		t.Fatalf("the sentence does not name src/spore_peer.rs in the sibling repo")
	}
}

func TestRoadmapWireSpecBulletCarriesTheSameFacts(t *testing.T) {
	root := repoRoot(t)
	doc, err := os.ReadFile(filepath.Join(root, "ROADMAP-PRODUCTION.md"))
	if err != nil {
		t.Fatalf("read ROADMAP-PRODUCTION.md: %v", err)
	}
	flat := strings.Join(strings.Fields(string(doc)), " ")
	idx := strings.Index(flat, "Wire spec done")
	if idx < 0 {
		t.Fatalf("the Wire spec bullet is gone from ROADMAP-PRODUCTION.md")
	}
	seg := flat[idx:]
	if len(seg) > 700 {
		seg = seg[:700]
	}
	goCount := wireSpecTestCount(t, root)
	m := wireRoadGoCountRe.FindStringSubmatch(seg)
	if m == nil {
		t.Fatalf("roadmap Wire spec bullet states no Go conformance count: %q", seg)
	}
	if m[1] != strconv.Itoa(goCount) {
		t.Fatalf("roadmap states %s Go conformance tests, tree derives %d", m[1], goCount)
	}
	if !strings.Contains(seg, "spore-peer") || !strings.Contains(seg, "not vendored") {
		t.Fatalf("roadmap bullet does not say the Rust tests live in the un-vendored sibling spore-peer repo: %q", seg)
	}
}

func TestThePreFixBlobsFailTheSameReaderByValue(t *testing.T) {
	root := repoRoot(t)
	goCount := wireSpecTestCount(t, root)
	rsTotal, rsNamed := wireRsCensus(t, root)

	before := blobAt(t, root, wireSpecPreFixBlob)
	if why := wireClaimOk(before, goCount, rsTotal, rsNamed); why == "" {
		t.Fatalf("pre-fix WIRE_SPEC blob %s passes the reader — the control proves nothing",
			wireSpecPreFixBlob[:12])
	} else if !strings.Contains(why, "Go conformance count") && !strings.Contains(why, "sibling") {
		// it must fail for the reason this fix addresses, not some unrelated one
		t.Fatalf("pre-fix WIRE_SPEC blob fails for an unexpected reason: %s", why)
	}
	if strings.Contains(before, "not vendored") {
		t.Fatalf("pre-fix WIRE_SPEC blob already says not vendored — it is the fixed text")
	}
	// it named the absent file with no qualifier: the defect, by value
	if !wireRsNameRe.MatchString(before) {
		t.Fatalf("pre-fix WIRE_SPEC blob does not name spore_peer.rs — the control is the wrong blob")
	}

	road := blobAt(t, root, roadmapWirePreFixBlob)
	flat := strings.Join(strings.Fields(road), " ")
	i := strings.Index(flat, "Wire spec done")
	if i < 0 {
		t.Fatalf("pre-fix ROADMAP blob has no Wire spec bullet")
	}
	seg := flat[i:]
	if len(seg) > 400 {
		seg = seg[:400]
	}
	if strings.Contains(seg, "not vendored") || strings.Contains(seg, "sibling") {
		t.Fatalf("pre-fix ROADMAP blob already says sibling/not vendored — wrong blob")
	}
}

func TestDroppingTheNotVendoredPhraseMakesTheReaderDisagree(t *testing.T) {
	root := repoRoot(t)
	doc, err := os.ReadFile(filepath.Join(root, "docs", "WIRE_SPEC.md"))
	if err != nil {
		t.Fatalf("read docs/WIRE_SPEC.md: %v", err)
	}
	mutated := strings.ReplaceAll(strings.ReplaceAll(string(doc), "not vendored here", "present here"), "tracks 0", "tracks 1")
	goCount := wireSpecTestCount(t, root)
	rsTotal, rsNamed := wireRsCensus(t, root)
	if why := wireClaimOk(mutated, goCount, rsTotal, rsNamed); why == "" {
		t.Fatalf("dropping the not-vendored phrase still passes — the phrase is not guarded")
	}
	// a wrong Go count must be caught too
	wrong := regexp.MustCompile(`\((\d+) tests in`).ReplaceAllString(string(doc),
		"("+strconv.Itoa(goCount+1)+" tests in")
	if wrong == string(doc) {
		t.Fatalf("the Go count did not change in the mutation — the regex missed")
	}
	if why := wireClaimOk(wrong, goCount, rsTotal, rsNamed); why == "" {
		t.Fatalf("a wrong Go count still passes — the comparison is not a guard")
	}
}
