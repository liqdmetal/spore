package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// A CENSUS, not a spot fix: this defect has now recurred at every layer that
// had its own copy of the fact, so the check is "which call sites render a
// retention policy, and does each of them go through the one renderer".
//
// The grep-shaped question ("does trimalert still echo the flag") is what missed
// the second daemon the first time. A census enumerates every site and fails in
// BOTH directions:
//
//	- a NEW site that interpolates a retention duration without calling
//	  mailbox.RetentionText is a defect (the fix did not reach it);
//	- a site that was fixed and then deleted or reworded so this census stops
//	  finding it means the census has drifted away from the source (an empty
//	  census passes vacuously).
//
// The count is pinned rather than compared to itself, for the same reason the
// other censuses on this lane pin theirs: a parser that finds zero sites and
// reports "no violations" is the tool this repository refuses to be.
//
// Fixed sites as of 2026-11-28: mailbox run (mailboxcmd.go) and mailbox host
// (mailboxhost.go). The help text in mailboxcmd.go's usage block mentions
// -log-ttl but renders no policy, so it is not a site.

const retentionCensusPinnedSites = 2

// retentionLogSites returns the file:line of every log/Printf call whose format
// string names a retention policy.
func retentionLogSites(t *testing.T) []string {
	t.Helper()
	var sites []string
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("cannot read cmd/spore: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") ||
			strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	fset := token.NewFileSet()
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			// Match log.Printf / log.Print / fmt.Sprintf / ... by selector name.
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "Printf", "Print", "Sprintf", "Fatalf", "Errorf":
			default:
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s := strings.ToLower(lit.Value)
			// A retention POLICY statement: names a retention/rot window. The
			// help text "-log-ttl ... retention" lives in a flag description
			// passed to fs.Duration, whose argument 0 is the flag name, so it
			// cannot appear here -- but if a future call renders one it should
			// be caught, so the match is on the rendered sentence only.
			if !strings.Contains(s, "retention") && !strings.Contains(s, "rots") {
				return true
			}
			if strings.Contains(s, "-log-ttl") {
				return true // flag help, not a rendered policy
			}
			pos := fset.Position(call.Pos())
			sites = append(sites, pos.Filename+":"+itoa(pos.Line))
			return true
		})
	}
	return sites
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// TestEveryRenderedRetentionPolicyGoesThroughTheOneRenderer is the guard.
func TestEveryRenderedRetentionPolicyGoesThroughTheOneRenderer(t *testing.T) {
	sites := retentionLogSites(t)
	t.Logf("retention-policy log sites found: %d", len(sites))
	for _, s := range sites {
		t.Logf("  %s", s)
	}

	// ANTI-VACUITY FIRST: a census that found nothing passes every check below
	// without having read anything.
	if len(sites) != retentionCensusPinnedSites {
		t.Fatalf("census found %d retention-policy log site(s), pinned %d: %v -- "+
			"either a new site renders a policy without the one renderer, or the "+
			"census has drifted from the source",
			len(sites), retentionCensusPinnedSites, sites)
	}

	// Now the content claim at each site: the format string must delegate.
	perFile := map[string]int{}
	for _, s := range sites {
		file := strings.SplitN(s, ":", 2)[0]
		perFile[file]++
	}
	for want, file := range map[string]string{
		"mailboxcmd.go":  "mailboxcmd.go",
		"mailboxhost.go": "mailboxhost.go",
	} {
		if perFile[want] == 0 {
			t.Fatalf("no retention-policy log site in %s; both daemons state the "+
				"policy, so a missing one means the census stopped reading it", file)
		}
	}

	// Read the two files and require a delegation to the one renderer inside
	// them. THE MATCH IS ON THE RENDERER FAMILY, not on one literal name, and
	// that is a widening in the guard's own subject rather than a relaxation of
	// it: `RetentionText(ttl)` is `RetentionTextFor(ttl, false)`, one renderer
	// with an axis, and a site that calls either is delegating. Before this the
	// check spelled `mailbox.RetentionText(` with the paren, so a site that
	// reached the SAME renderer with the reclaim setting known -- the correct
	// call, since the flag is in scope at both daemons -- failed a guard whose
	// stated subject is "is this site echoing the raw duration". The control
	// below still separates the two shapes: it requires the UNDELEGATED form to
	// be a site, and the raw `*logTTL` interpolated with no renderer at all is
	// what the failing shape looks like.
	var rendererCall = regexp.MustCompile(`mailbox\.RetentionText(For)?\(`)
	for file := range perFile {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		if !rendererCall.MatchString(string(src)) {
			t.Fatalf("%s renders a retention policy but never calls "+
				"mailbox.RetentionText/mailbox.RetentionTextFor, so it is echoing the "+
				"configured duration back instead of stating the policy in force", file)
		}
	}
}

// TestTheCensusCanSeeADeliberateViolation is the CONTROL, and it must pass on
// both trees: it proves the census's matcher actually matches, using a string
// shape the real tree does not contain.
func TestTheCensusCanSeeADeliberateViolation(t *testing.T) {
	// The shape a violating site has: a Printf whose format states a retention
	// policy and interpolates the raw duration.
	violating := `log.Printf("mailbox: message log is ENCRYPTED; retention %s", *logTTL)`
	fixed := `log.Printf("mailbox: message log is ENCRYPTED; retention %s", mailbox.RetentionText(*logTTL))`

	for _, tc := range []struct {
		src  string
		want bool
	}{
		{violating, true},
		{fixed, true}, // both are SITES; the content check is what differs
		{`log.Printf("mailbox: serving on %s", addr)`, false},
		{`log.Printf("mailbox: reaped %d burned body(ies)", n)`, false},
	} {
		s := strings.ToLower(tc.src)
		got := (strings.Contains(s, "retention") || strings.Contains(s, "rots")) &&
			!strings.Contains(s, "-log-ttl")
		if got != tc.want {
			t.Fatalf("matcher classified %q as site=%v, want %v", tc.src, got, tc.want)
		}
	}
}
