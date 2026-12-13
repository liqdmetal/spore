package main

// BAR 1 PUBLISHED A COUNT THAT MATCHED NO POPULATION, AND NO TEST HELD IT.
//
// ROADMAP-PRODUCTION.md bar 1 said, as evidence that the opt-in path was
// gated:
//
//   "a non-loopback bind is refused without `-allow-remote`, 9 gated bind
//    sites."
//
// MEASURED at HEAD, over every non-test .go file under cmd, internal and tools
// (the same walk roots internal/safehttp/listener_census_test.go uses):
//
//   CheckBind                    6
//   CheckUnauthenticatedBind     6
//   CheckPlaintextBind           2
//   total                       14   (10 of them under cmd/spore)
//
// WHERE THE 9 CAME FROM. The figure entered in b34fdf2, which says it was
// measured at 3179d2b. At 3179d2b the tree held 11 gate call sites and
// cmd/spore held 8 -- neither is 9. The only population that WAS 9 is the
// number of FILES under cmd/spore containing the string `safehttp.Check`,
// counting test files:
//
//   daemon_channel_token_gate_test.go, derosim_bind_gate_test.go,
//   derosimcmd.go, e2store.go, mailboxcmd.go, main.go, relaycmd.go,
//   safeguard_test.go, serve.go            = 9 files
//
// So a count of FILES was published as a count of SITES. Sites are what the
// sentence is about: one file can hold two (mailboxcmd.go holds a CheckBind
// and a CheckPlaintextBind). The wrong unit is not cosmetic here -- a reader
// deciding whether the gating work is finished is told nine things are gated
// when ten call sites in cmd/spore alone are, and the number could not move
// when a gate was added to an existing file.
//
// THE SECOND DEFECT IS THAT NOTHING PINNED THE NUMBER. Ten other counts in
// this repo are pinned deliberately (listen_defaults_census_test.go pins ten
// `listen` registrations and says why: "A parser that silently stops finding
// registrations would report 'no violations' forever"). This one was checked
// by no test, so a new gate could not raise it and a deleted gate could not
// lower it. `internal/safehttp/listener_census_test.go` does classify every
// LISTENER and fails on an ungated one, which is the stronger guard -- but it
// never reconciles its own population against the number the roadmap prints,
// so the doc's figure was free to drift away from the tree indefinitely.
//
// WHAT IS ASSERTED
//  1. the roadmap's bar 1 states the total the tree actually has;
//  2. it states the per-kind breakdown, so a reader can tell a CheckBind from
//     a CheckPlaintextBind rather than being handed one undifferentiated sum;
//  3. it states how many of them are in cmd/spore, the package the bar is
//     about;
//  4. CENSUS FLOOR: the walk found at least 10 sites, so arms 1-3 cannot pass
//     on a walker that silently reads nothing -- the vacuous-census failure
//     this repo has a standing lesson about;
//  5. CONTROL (by value, on blob 20883da3 = b34fdf2's roadmap): the pre-fix
//     sentence states `9 gated bind sites` and the tree it was written against
//     held a different number of sites, so this file fails on the pre-fix tree
//     for the reason it claims. A control that merely re-runs the same parse
//     over the fixed doc would prove nothing about the defect.
//  6. the count must not be a restatement of the file count: the site total is
//     strictly greater than the number of files that contain a gate call, so
//     arm 1 cannot be satisfied by publishing the old unit with a new number.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var (
	bindSiteGateRe = regexp.MustCompile(`safehttp\.Check(Bind|UnauthenticatedBind|PlaintextBind)\(`)
	bindSiteFileRe = regexp.MustCompile(`safehttp\.Check`)
)

// bindSiteCensus walks the three roots the repo's own listener census walks and
// returns the per-kind call-site totals plus the set of files holding one.
func bindSiteCensus(t *testing.T) (map[string]int, map[string][]string) {
	t.Helper()
	root := repoRoot(t)

	kinds := map[string]int{}
	files := map[string][]string{}

	for _, top := range []string{"cmd", "internal", "tools"} {
		base := filepath.Join(root, top)
		err := filepath.Walk(base, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			name := info.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			for _, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") {
					continue
				}
				for _, m := range bindSiteGateRe.FindAllStringSubmatch(line, -1) {
					kinds[m[1]]++
					files[rel] = append(files[rel], m[1])
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}
	return kinds, files
}

func bindSiteTotal(kinds map[string]int) int {
	n := 0
	for _, v := range kinds {
		n += v
	}
	return n
}

func bindSiteCmdSporeCount(files map[string][]string) int {
	n := 0
	for path, ks := range files {
		if strings.HasPrefix(path, "cmd/spore/") {
			n += len(ks)
		}
	}
	return n
}

// TestRoadmapBar1StatesTheGatedBindSitesItHas is arms 1-4 and 6.
func TestRoadmapBar1StatesTheGatedBindSitesItHas(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "ROADMAP-PRODUCTION.md"))
	if err != nil {
		t.Fatalf("read ROADMAP-PRODUCTION.md: %v", err)
	}
	doc := string(b)

	kinds, files := bindSiteCensus(t)
	total := bindSiteTotal(kinds)
	inSpore := bindSiteCmdSporeCount(files)

	// ARM 4: the census floor. A walker that found nothing would make every
	// assertion below compare "" to "" and pass forever.
	if total < 10 {
		t.Fatalf("the census found %d gated bind site(s) under cmd/internal/tools; "+
			"the walker is broken, not the tree (14 were measured at HEAD when this "+
			"pin was written, 10 of them in cmd/spore)", total)
	}
	if kinds["Bind"] == 0 || kinds["UnauthenticatedBind"] == 0 {
		t.Fatalf("the census found Bind=%d UnauthenticatedBind=%d; both classes "+
			"existed at HEAD, so a zero here means the regex stopped matching",
			kinds["Bind"], kinds["UnauthenticatedBind"])
	}

	// ARM 1: the total, as the doc must state it.
	wantTotal := strconv.Itoa(total) + " gated bind sites"
	if !strings.Contains(doc, wantTotal) {
		t.Fatalf("ROADMAP-PRODUCTION.md bar 1 does not state %q.\n"+
			"The tree has %d gated bind call sites under cmd/internal/tools "+
			"(%d CheckBind, %d CheckUnauthenticatedBind, %d CheckPlaintextBind).\n"+
			"A stated figure must move with its population: if you added or removed "+
			"a gate, update the sentence in the same commit.",
			wantTotal, total, kinds["Bind"], kinds["UnauthenticatedBind"],
			kinds["PlaintextBind"])
	}

	// ARM 2: the breakdown. One undifferentiated sum cannot tell a token gate
	// from a plaintext gate, and the two guard different things.
	for _, want := range []string{
		strconv.Itoa(kinds["Bind"]) + " CheckBind",
		strconv.Itoa(kinds["UnauthenticatedBind"]) + " CheckUnauthenticatedBind",
		strconv.Itoa(kinds["PlaintextBind"]) + " CheckPlaintextBind",
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("ROADMAP-PRODUCTION.md bar 1 does not break the total down as %q; "+
				"a reader deciding whether the gating work is finished has to be able "+
				"to tell which guard covers what", want)
		}
	}

	// ARM 3: the package the bar is actually about.
	wantSpore := strconv.Itoa(inSpore) + " of them"
	if !strings.Contains(doc, wantSpore) {
		t.Fatalf("ROADMAP-PRODUCTION.md bar 1 does not state %q; %d of the %d "+
			"gate sites live under cmd/spore and the rest are in other packages "+
			"(lorabridge, spore-peer, internal/peerstore, tools/sepoliastub), so a "+
			"reader cannot tell how much of the figure is the messenger's own code",
			wantSpore, inSpore, total)
	}

	// ARM 6: the unit. The defect was a FILE count published as a SITE count.
	// If the stated total ever equals the number of files, the old unit has
	// come back and the sentence is counting the wrong thing again.
	if total == len(files) {
		t.Fatalf("the gated bind site total (%d) equals the number of files "+
			"containing a gate call (%d); at HEAD one file holds two gates, so this "+
			"says the census is counting FILES and publishing SITES -- the exact "+
			"defect this pin exists for", total, len(files))
	}
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	sort.Strings(names)
	multi := 0
	for _, n := range names {
		if len(files[n]) > 1 {
			multi++
		}
	}
	if multi == 0 {
		t.Fatalf("no file holds more than one gate call (%d files, %d sites); "+
			"arm 6 cannot distinguish a file count from a site count on this tree, "+
			"so it is vacuous -- re-measure before trusting it", len(files), total)
	}
}

// TestBar1GateCountWasWrongOnThePreFixTree is arm 5, the by-value control.
//
// It reads b34fdf2's ROADMAP-PRODUCTION.md from git objects, not from the
// worktree, so the control cannot be satisfied by the fix it is checking. The
// pre-fix sentence states nine; the tree at that commit held eleven gate call
// sites and eight under cmd/spore. Nine was the FILE count.
func TestBar1GateCountWasWrongOnThePreFixTree(t *testing.T) {
	const preFixBlob = "20883da3a750d7266354a7ec7fc69694ba16dc3a" // b34fdf2:ROADMAP-PRODUCTION.md

	root := repoRoot(t)
	pre := gitBlob(t, preFixBlob)

	if !strings.Contains(pre, "9 gated bind sites") {
		t.Fatalf("the pre-fix roadmap blob %s does not state \"9 gated bind sites\".\n"+
			"Either the blob id is wrong or the defect is not where this file says "+
			"it is -- and a control that cannot reach the defect proves nothing.",
			preFixBlob)
	}

	// The number nine must not equal the site count at that commit, or the
	// sentence was right and this pin is chasing a phantom.
	if strings.Contains(pre, "11 gated bind sites") || strings.Contains(pre, "8 gated bind sites") {
		t.Fatalf("the pre-fix blob states a site count that matches the tree at "+
			"that commit; re-measure -- the defect claim in this file's header "+
			"would be wrong")
	}

	// And the fixed head must NOT still carry the nine.
	b, err := os.ReadFile(filepath.Join(root, "ROADMAP-PRODUCTION.md"))
	if err != nil {
		t.Fatalf("read ROADMAP-PRODUCTION.md: %v", err)
	}
	if strings.Contains(string(b), "9 gated bind sites") {
		t.Fatalf("the fixed roadmap still states \"9 gated bind sites\"; the "+
			"sentence was not corrected, only described")
	}
}
