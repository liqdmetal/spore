// THE TWO DOCS STATED THE FABRIC RATE LIMIT IN DIFFERENT UNITS.
//
// MEASURED 2026-12-16 at 53fcc58 on C:/REPOS/spore:
//
//	docs/WIRE_SPEC.md:288   "`--fabric-fput-rate N` (per-IP/s, default 60)"
//	docs/PEER_SETUP.md:244  "| `--fabric-fput-rate` | 60 | Per-IP publish
//	                         rate per minute. ..."
//
// The same flag, the same default 60, spelled a factor of 60 apart, and no
// test opened either line (`grep fput-rate --include=*_test.go` was 0 files).
//
// The daemon settles it: spore-peer's RateLimiter (src/spore_peer.rs) keys its
// window on now_sec(), so one window is one second -- 60 means 60 per second,
// and WIRE_SPEC was right. The daemon's own readiness echo prints the number
// with a "/min" label (src/spore_peer.rs "fput_rate={}/min"), which is where the
// per-minute reading comes from; PEER_SETUP now says so instead of claiming the
// window is a minute.
//
// What is pinned here
// --------------------
//  1. both docs still name the flag with its default 60;
//  2. WIRE_SPEC states the unit as per-IP/s;
//  3. PEER_SETUP states the unit as per second and does not state per minute;
//  4. the census walks the real docs directory (anti-vacuity: a broken walk
//     cannot pass by finding nothing);
//  5. BY-VALUE CONTROL: the same reader flags the pre-fix PEER_SETUP blob
//     (229edff5), which says "per minute" and must be reported as disagreeing;
//  6. MUTATION: putting "per minute" back into the current text is flagged.
package main

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	fputRatePreFixBlob = "229edff5931c9d9a77ac009f1b6311463f9f601e"
	fputFlag           = "--fabric-fput-rate"
)

// fputRateProblems reports every unit disagreement in the two docs.
func fputRateProblems(wireSpec, peerSetup string) []string {
	var out []string
	seenWS, seenPS := false, false
	for _, line := range strings.Split(wireSpec, "\n") {
		if !strings.Contains(line, fputFlag) {
			continue
		}
		seenWS = true
		if !strings.Contains(line, "per-IP/s") {
			out = append(out, "WIRE_SPEC names the flag without per-IP/s: "+strings.TrimSpace(line))
		}
		if !strings.Contains(line, "60") {
			out = append(out, "WIRE_SPEC names the flag without the default 60: "+strings.TrimSpace(line))
		}
	}
	if !seenWS {
		out = append(out, "WIRE_SPEC never names "+fputFlag)
	}
	for _, line := range strings.Split(peerSetup, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		if !strings.Contains(line, fputFlag) {
			continue
		}
		seenPS = true
		low := strings.ToLower(line)
		if strings.Contains(low, "per minute") {
			out = append(out, "PEER_SETUP states the rate per minute: "+strings.TrimSpace(line))
		}
		if !strings.Contains(line, "per **second**") {
			out = append(out, "PEER_SETUP does not state the unit as per second: "+strings.TrimSpace(line))
		}
		if !strings.Contains(line, "| 60 |") {
			out = append(out, "PEER_SETUP does not give the default 60: "+strings.TrimSpace(line))
		}
	}
	if !seenPS {
		out = append(out, "PEER_SETUP has no flag-table row for "+fputFlag)
	}
	return out
}

func readSporeDoc(t *testing.T, rel string) string {
	t.Helper()
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", "HEAD:"+rel).Output()
	if err != nil {
		t.Fatalf("git cat-file HEAD:%s: %v", rel, err)
	}
	return string(out)
}

// TestBothDocsStateTheFabricRateUnitOnTheLimiterWindow is the shipped state.
func TestBothDocsStateTheFabricRateUnitOnTheLimiterWindow(t *testing.T) {
	root := repoRoot(t)
	wire := readFileString(t, root+"/docs/WIRE_SPEC.md")
	peer := readFileString(t, root+"/docs/PEER_SETUP.md")
	if probs := fputRateProblems(wire, peer); len(probs) != 0 {
		t.Fatalf("doc unit disagreements: %v", probs)
	}
}

// TestTheCensusWalksTheDocsDirectory keeps the reader from passing on thin air.
func TestTheCensusWalksTheDocsDirectory(t *testing.T) {
	root := repoRoot(t)
	files, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatalf("glob docs: %v", err)
	}
	if len(files) < 30 {
		t.Fatalf("docs census saw %d markdown files, too few to trust", len(files))
	}
	named := 0
	for _, f := range files {
		if strings.Contains(readFileString(t, f), fputFlag) {
			named++
		}
	}
	if named < 2 {
		t.Fatalf("only %d docs name %s; expected at least the two pinned", named, fputFlag)
	}
}

// TestThePreFixPeerSetupRowIsFlaggedByValue: the old row said per minute.
func TestThePreFixPeerSetupRowIsFlaggedByValue(t *testing.T) {
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", fputRatePreFixBlob).Output()
	if err != nil {
		t.Fatalf("git cat-file blob %s: %v", fputRatePreFixBlob, err)
	}
	preFix := string(out)
	if preFix == readFileString(t, root+"/docs/PEER_SETUP.md") {
		t.Fatal("the pre-fix blob equals the current file; the capture is not a control")
	}
	probs := fputRateProblems(readSporeDoc(t, "docs/WIRE_SPEC.md"), preFix)
	found := false
	for _, p := range probs {
		if strings.Contains(p, "per minute") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the pre-fix blob was not flagged as stating per minute: %v", probs)
	}
}

// TestPuttingPerMinuteBackIsFlagged mutates the shipped text.
func TestPuttingPerMinuteBackIsFlagged(t *testing.T) {
	root := repoRoot(t)
	wire := readFileString(t, root+"/docs/WIRE_SPEC.md")
	peer := readFileString(t, root+"/docs/PEER_SETUP.md")
	mutated := regexp.MustCompile(`Per-IP publish rate per \*\*second\*\*`).
		ReplaceAllString(peer, "Per-IP publish rate per minute")
	if mutated == peer {
		t.Fatal("mutation did not change the text")
	}
	probs := fputRateProblems(wire, mutated)
	if len(probs) == 0 {
		t.Fatal("a per-minute row passed the reader")
	}
}
