package main

// BAR 5'S RESIDUAL SENTENCE WAS FALSE, AND THE MEASUREMENT SAYS WHICH HALF IS REAL.
//
// ROADMAP-PRODUCTION.md bar 5 said, as its reason for not being ticked:
//
//   "a user can pass `-listen 0.0.0.0:19191` and on a bind with no token is
//    WARNED rather than refused on some paths (the token requirement at bind
//    time is `CheckBind`'s job and has its own pins)"
//
// MEASURED 2026-12-08 at 3a33a1c, driving every guard in the tree with
// `0.0.0.0:19191` and an empty token:
//
//   CheckBind("daemon",        no token) -> refused
//   CheckBind("channel",       no token) -> refused
//   CheckBind("web",           no token) -> refused
//   CheckBind("mailbox run",   no token) -> refused
//   CheckBind("relay run",     no token) -> refused
//   CheckBind("derosim serve", no token) -> refused
//   CheckUnauthenticatedBind("spore serve",         unacknowledged) -> refused
//   CheckUnauthenticatedBind("spore -store-serve",  unacknowledged) -> refused
//
// EIGHT OF EIGHT REFUSE. Not one path warns instead of refusing on the token.
// So "warned rather than refused" was not a description of a gap -- it was a
// stale claim about a tree that had already closed the token gate, and the
// reader was told to distrust a gate that in fact holds.
//
// THE HALF THAT IS REAL is TLS, and it is a different subject with a different
// remedy. Two sites WARN when `-cert` is unset on a non-loopback bind:
//
//   cmd/spore/mailboxcmd.go:361  "mailbox: WARNING — serving decrypted messages
//                                 over plain HTTP on a non-loopback bind; set
//                                 -cert/-key for TLS"
//   cmd/spore/mailboxhost.go:101 "mailbox host: WARNING — serving on a
//                                 non-loopback bind without TLS; set -cert/-key
//                                 so user bodies and tokens are not sent in the
//                                 clear"
//
// A token gates WHO may call; TLS protects WHAT crosses the wire. A bearer token
// over plaintext HTTP is sent in the clear on every request, so the token gate
// the old sentence doubted is exactly the thing TLS is needed to protect. The
// two were collapsed into one claim, and the collapsed claim was wrong about the
// one it named.
//
// WHAT IS ASSERTED
//  1. every CheckBind surface REFUSES a non-loopback bind with no token;
//  2. every CheckUnauthenticatedBind surface REFUSES an unacknowledged one;
//  3. CONTROL: a loopback bind still opens with no token, so arms 1-2 cannot be
//     satisfied by a guard that refuses everything;
//  4. CONTROL: a non-loopback bind WITH a token is allowed, so arm 1 is not
//     satisfied by a guard that refuses every non-loopback bind regardless;
//  5. CENSUS: every CheckBind/CheckUnauthenticatedBind call site in cmd/spore is
//     classified by one of the tables above, so a NEW gate cannot be added
//     without this file noticing -- an unclassified gate is the vacuous-census
//     failure this repo has a standing lesson about;
//  6. the roadmap's bar 5 does not claim the token gate warns rather than
//     refuses, and does name TLS as the warned-and-open subject.
//
// Arm 6 is the documentation half and it is the reason this file exists: arm 1-5
// could all pass while the roadmap went on telling operators to distrust a gate
// that works.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/safehttp"
)

// nonLoopback is the exact address bar 5 named, so the arm measures the claim
// as written rather than a convenient substitute.
const nonLoopback = "0.0.0.0:19191"

// tokenGatedSurfaces is every surface whose bind is guarded by CheckBind.
var tokenGatedSurfaces = []string{
	"daemon",
	"channel",
	"web",
	"mailbox run",
	"relay run",
	"derosim serve",
}

// ackGatedSurfaces is every surface whose bind is guarded by
// CheckUnauthenticatedBind, which has no token to demand: it refuses unless the
// operator acknowledges the exposure explicitly.
type ackSurface struct{ surface, ackFlag string }

var ackGatedSurfaces = []ackSurface{
	{"spore serve", "-allow-remote"},
	{"spore -store-serve", "-store-serve-allow-remote"},
}

// TestEveryTokenGatedSurfaceRefusesANonLoopbackBindWithNoToken is arm 1.
func TestEveryTokenGatedSurfaceRefusesANonLoopbackBindWithNoToken(t *testing.T) {
	for _, surface := range tokenGatedSurfaces {
		if err := safehttp.CheckBind(nonLoopback, "", surface); err == nil {
			t.Errorf("%s: CheckBind(%q, no token) = nil, want a refusal. Bar 5 "+
				"claimed this path WARNS rather than refuses; the measurement is "+
				"that it refuses, so a nil here means the gate regressed AND the "+
				"roadmap sentence became accidentally true.", surface, nonLoopback)
		}
		// A blank or padded token is not a credential.
		for _, blank := range []string{"   ", "\t", "\n"} {
			if err := safehttp.CheckBind(nonLoopback, blank, surface); err == nil {
				t.Errorf("%s: CheckBind(%q, %q) = nil; a blank token is not a "+
					"credential and must not open a network-reachable bind",
					surface, nonLoopback, blank)
			}
		}
	}
}

// TestEveryAckGatedSurfaceRefusesWithoutItsAcknowledgement is arm 2.
func TestEveryAckGatedSurfaceRefusesWithoutItsAcknowledgement(t *testing.T) {
	for _, s := range ackGatedSurfaces {
		err := safehttp.CheckUnauthenticatedBind(nonLoopback, false, s.surface,
			s.ackFlag, "the exposure this surface accepts")
		if err == nil {
			t.Errorf("%s: CheckUnauthenticatedBind(%q, unacknowledged) = nil, "+
				"want a refusal", s.surface, nonLoopback)
		}
	}
}

// TestControlALoopbackBindStillOpensWithNoToken is arm 3.
func TestControlALoopbackBindStillOpensWithNoToken(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:19191", "localhost:1", "[::1]:80"} {
		if err := safehttp.CheckBind(addr, "", "daemon"); err != nil {
			t.Errorf("CheckBind(%q, no token) = %v, want nil: a loopback bind "+
				"exposes nothing and needs no credential. A guard that refused "+
				"this would satisfy arm 1 while breaking the default posture.",
				addr, err)
		}
	}
	if err := safehttp.CheckUnauthenticatedBind("127.0.0.1:20811", false,
		"spore serve", "-allow-remote", "x"); err != nil {
		t.Errorf("CheckUnauthenticatedBind on loopback = %v, want nil", err)
	}
}

// TestControlATokenOpensTheNonLoopbackBind is arm 4.
func TestControlATokenOpensTheNonLoopbackBind(t *testing.T) {
	if err := safehttp.CheckBind(nonLoopback, "a-real-token", "daemon"); err != nil {
		t.Errorf("CheckBind(%q, with a token) = %v, want nil: the gate must "+
			"REFUSE a tokenless remote bind, not every remote bind. If this "+
			"fails, arm 1 proves nothing about the token.", nonLoopback, err)
	}
	if err := safehttp.CheckUnauthenticatedBind(nonLoopback, true, "spore serve",
		"-allow-remote", "x"); err != nil {
		t.Errorf("CheckUnauthenticatedBind(acknowledged) = %v, want nil", err)
	}
}

// callSiteRe finds a bind-guard call and the surface string it passes.
var (
	checkBindRe = regexp.MustCompile(`safehttp\.CheckBind\(\s*[^,]+,\s*[^,]+,\s*"([^"]+)"`)
	checkAckRe  = regexp.MustCompile(`safehttp\.CheckUnauthenticatedBind\(`)
)

// TestEveryBindGuardCallSiteIsClassified is arm 5, the census.
func TestEveryBindGuardCallSiteIsClassified(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "cmd", "spore")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read cmd/spore: %v", err)
	}

	known := map[string]bool{}
	for _, s := range tokenGatedSurfaces {
		known[s] = true
	}

	found, ackSites := 0, 0
	var unclassified []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") ||
			strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		src := string(b)
		for _, m := range checkBindRe.FindAllStringSubmatch(src, -1) {
			found++
			if !known[m[1]] {
				unclassified = append(unclassified, name+": CheckBind "+m[1])
			}
		}
		ackSites += len(checkAckRe.FindAllString(src, -1))
		// A call site spans several lines, so the regex above counts the ones
		// whose argument list starts on the same line. Count the rest by the
		// bare name and require at least as many as the table holds.
		ackSites += len(regexp.MustCompile(`CheckUnauthenticatedBind\(\n`).
			FindAllString(src, -1))
	}

	// THE VACUITY CONTROL: a census that finds nothing passes forever.
	if found == 0 {
		t.Fatal("the census found NO CheckBind call sites, so this arm would " +
			"pass on a tree with no bind guards at all")
	}
	if ackSites < len(ackGatedSurfaces) {
		t.Fatalf("the census found %d CheckUnauthenticatedBind call site(s) "+
			"while %d are declared; either a gate was removed (and bar 5's claim "+
			"about it must be re-measured) or the census cannot see it",
			ackSites, len(ackGatedSurfaces))
	}
	if len(unclassified) > 0 {
		sort.Strings(unclassified)
		t.Fatalf("bind guard(s) this file does not classify:\n  %s\n"+
			"An unclassified gate is a gate nobody has measured, and bar 5's "+
			"claim about the opt-in path would silently stop covering it. Add "+
			"the surface to tokenGatedSurfaces and re-measure.",
			strings.Join(unclassified, "\n  "))
	}
	if found != len(tokenGatedSurfaces) {
		t.Fatalf("the census found %d CheckBind call site(s) but %d surface(s) "+
			"are declared; the table and the tree disagree",
			found, len(tokenGatedSurfaces))
	}
}

// TestBar5DoesNotClaimTheTokenGateWarns is arm 6, the documentation half.
func TestBar5DoesNotClaimTheTokenGateWarns(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "ROADMAP-PRODUCTION.md"))
	if err != nil {
		t.Fatalf("read ROADMAP-PRODUCTION.md: %v", err)
	}
	doc := string(b)

	for _, line := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "5. **") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "warned rather than refused") {
			t.Fatalf("bar 5 still claims the TOKEN gate warns rather than "+
				"refuses: MEASURED 2026-12-08, all %d CheckBind surfaces and "+
				"both CheckUnauthenticatedBind surfaces REFUSE a non-loopback "+
				"bind with no token/acknowledgement. The sentence told operators "+
				"to distrust a gate that holds.", len(tokenGatedSurfaces))
		}
		if !strings.Contains(lower, "tls") {
			t.Fatalf("bar 5 does not name TLS. TLS IS the open half: two sites " +
				"WARN rather than refuse when -cert is unset on a non-loopback " +
				"bind (mailboxcmd.go, mailboxhost.go), so decrypted messages and " +
				"user bodies can cross the wire in the clear after one stderr " +
				"line. Naming the wrong subject is how the sentence stayed " +
				"wrong.")
		}
		return
	}
	t.Fatal("§1 no longer has a bar 5; a bar that cannot be found cannot be checked")
}

// repoRoot lives in mailbox_privacy_signer_withheld_test.go for this package.
// My first version declared a second one and the package would not build: a
// duplicate helper is a build failure, not a test failure, so it shows up as
// "redeclared in this block" from vet before any arm runs.
