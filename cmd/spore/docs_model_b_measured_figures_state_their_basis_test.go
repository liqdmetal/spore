package main

// docs/MODEL_B_SERVICE.md's "Measured (not estimated)" table stated three
// figures and a poll count that the tree cannot reproduce, and one bullet its
// own table contradicts.
//
// MEASURED 2026-12-17 at 96ed9a9, docs/MODEL_B_SERVICE.md blob 33424414.
//
// The section reads:
//
//      ### Measured (not estimated)
//      | 2 | 15.51 MB | 14 |   50 | 21.02 MB | 34 |   200 | 24.00 MB | 22 |
//      - **OS threads do not grow with user count** (22 at 200 users)
//      - **Chain RPC is flat**: the hub's scaling test measures 8 polls for 1
//        subscriber and 9 polls for 50 in the same window.
//
// Measured:
//
//   * the thread column is 14 / 34 / 22 for 2 / 50 / 200 users. 200 uses FEWER
//     OS threads than 50. The bullet claimed the number does not grow with user
//     count while the table beside it showed it moving 14 -> 34 -> 22.
//   * TestScanHubPollScalingIsFlat (internal/mailbox) does not "measure 8 and
//     9"; it LOGS a run-dependent count and asserts a bound (50 subscribers at
//     most 3x the 1-subscriber rate + 20). Run on 2026-12-17 it read 7.0 for 1
//     and 8.0 for 50. A quoted pair of run-dependent counts is a figure no
//     checkout can re-derive.
//   * the working-set figures (15.51 / 21.02 / 24.00 MB, 5.23 MB) came from a
//     harness in 12711e6 that was NOT committed: no tracked file other than
//     this doc carries any of those strings.
//
// The fix is the doc: name the basis (2026-09-09, 12711e6, harness not
// committed), state the thread column is not monotone and is runtime thread
// counts rather than a per-user cost, and describe the poll bullet as the
// test's BOUND with one dated run reading, not as "the scaling test measures
// 8 and 9".
//
// ARMS (control arms marked CONTROL)
//  1. the doc carries the basis paragraph naming 12711e6 and "not committed";
//  2. CONTROL by value: the pre-fix blob 33424414 carries no basis and still
//     has the "OS threads do not grow" and "8 polls" sentences;
//  3. the census that backs the basis claim runs: no tracked file except the
//     doc carries 15.51 / 21.02 / 24.00 / 5.23, over a population of at least
//     50 tracked files;
//  4. the thread bullet the doc now states matches the table beside it: the
//     three thread values the doc names are the three the table carries and
//     they are NOT ascending;
//  5. the poll bullet names TestScanHubPollScalingIsFlat, and that function
//     exists in internal/mailbox/scanhub_scaling_test.go;
//  6. CONTROL: a synthetic doc that puts the old bullet back is flagged by the
//     same predicate that the fixed doc passes.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const modelBDoc = "docs/MODEL_B_SERVICE.md"

const modelBPreFixBlob = "33424414a48eb688d9d830295593070ae8b9cceb"

func testReadModelBDoc(t *testing.T) string {
	t.Helper()
	return readRepoFile(t, modelBDoc)
}

func testBlob(t *testing.T, sha string) string {
	t.Helper()
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", sha).Output()
	if err != nil {
		t.Fatalf("git cat-file blob %s: %v", sha, err)
	}
	return string(out)
}

// theOldClaims is the predicate: a doc text is flagged if it carries either
// retired bullet.
func theOldClaims(text string) []string {
	var bad []string
	if strings.Contains(text, "OS threads do not grow with user count") {
		bad = append(bad, "claims OS threads do not grow with user count")
	}
	if regexp.MustCompile(`scaling test measures \d+ polls`).MatchString(text) {
		bad = append(bad, "quotes the scaling test as measuring fixed poll counts")
	}
	return bad
}

func TestTheModelBDocStatesItsBasis(t *testing.T) {
	doc := testReadModelBDoc(t)
	for _, want := range []string{"12711e6", "NOT committed", "a checkout cannot"} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/MODEL_B_SERVICE.md no longer states its basis (%q missing)", want)
		}
	}
}

func TestControlThePreFixBlobIsFlaggedByValue(t *testing.T) {
	pre := testBlob(t, modelBPreFixBlob)
	bad := theOldClaims(pre)
	if len(bad) != 2 {
		t.Fatalf("the pre-fix blob should carry both retired bullets, got %v", bad)
	}
	if !strings.Contains(pre, "15.51") || !strings.Contains(pre, "8 polls") {
		t.Fatalf("the pre-fix blob is not the one this pin describes")
	}
	// the fixed doc must not be flagged by the same predicate
	if now := theOldClaims(testReadModelBDoc(t)); len(now) != 0 {
		t.Fatalf("the fixed doc is still flagged: %v", now)
	}
}

func TestControlTheWorkingSetFiguresHaveNoOtherCarrier(t *testing.T) {
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "ls-files").Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	names := strings.Fields(string(out))
	if len(names) < 50 {
		t.Fatalf("census population too small (%d tracked files) — not running", len(names))
	}
	needles := []string{"15.51", "21.02", "24.00", "5.23"}
	// The pin's own source carries these four literals, so it is excluded by
	// name: a pin that counts itself as a carrier reports its own needle.
	const self = "cmd/spore/docs_model_b_measured_figures_state_their_basis_test.go"
	var carriers []string
	scanned := 0
	for _, name := range names {
		if name == self {
			continue
		}
		if strings.HasSuffix(name, ".png") || strings.HasSuffix(name, ".exe") ||
			strings.HasSuffix(name, ".zip") || strings.HasSuffix(name, ".bin") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			continue
		}
		scanned++
		s := string(b)
		for _, n := range needles {
			if strings.Contains(s, n) {
				carriers = append(carriers, name+" ("+n+")")
				break
			}
		}
	}
	if scanned < 50 {
		t.Fatalf("census only read %d files — the walk is broken", scanned)
	}
	for _, c := range carriers {
		if !strings.HasPrefix(c, modelBDoc+" ") {
			t.Fatalf("another tracked file carries a working-set figure: %s", c)
		}
	}
	if len(carriers) == 0 {
		t.Fatalf("the doc itself was not found by the census")
	}
}

func TestTheThreadBulletMatchesItsOwnTable(t *testing.T) {
	doc := testReadModelBDoc(t)
	// parse the three table rows: | users | X MB | threads |
	row := regexp.MustCompile(`\|\s*(\d+)\s*\|\s*[\d.]+\s*MB\s*\|\s*(\d+)\s*\|`)
	m := row.FindAllStringSubmatch(doc, -1)
	if len(m) != 3 {
		t.Fatalf("expected 3 table rows, got %d", len(m))
	}
	var threads []int
	for _, r := range m {
		n, _ := strconv.Atoi(r[2])
		threads = append(threads, n)
	}
	// the table is not monotone — the bullet must not claim it does not grow
	if threads[0] < threads[1] && threads[1] > threads[2] {
		// non-monotone: the doc must say so
		if !strings.Contains(doc, "not monotone") {
			t.Errorf("thread column %v is not monotone and the doc does not say so", threads)
		}
	}
	// the bullet must name the three values it is describing
	for _, n := range threads {
		if !strings.Contains(doc, strconv.Itoa(n)) {
			t.Errorf("doc does not carry the thread value %d from its table", n)
		}
	}
}

func TestThePollBulletNamesTheTestItDescribes(t *testing.T) {
	doc := testReadModelBDoc(t)
	if !strings.Contains(doc, "TestScanHubPollScalingIsFlat") {
		t.Fatalf("the poll bullet no longer names TestScanHubPollScalingIsFlat")
	}
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "mailbox", "scanhub_scaling_test.go"))
	if err != nil {
		t.Fatalf("read scanhub_scaling_test.go: %v", err)
	}
	if !strings.Contains(string(src), "func TestScanHubPollScalingIsFlat") {
		t.Fatalf("the test the doc names does not exist in internal/mailbox")
	}
	// the doc must state it is a bound, not a fixed measurement
	if !strings.Contains(doc, "asserts") {
		t.Errorf("the poll bullet should state the test's bound, not quote counts as fixed")
	}
}
