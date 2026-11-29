package main

// Product bar 5: "An ordinary user cannot configure it into an unsafe state by
// default." The roadmap records that bar as FALSE and says the failure is that
// every dangerous surface is the default.
//
// WHAT IS ALREADY TRUE, MEASURED 2026-12-07
// ----------------------------------------
// All ten `listen` registrations in this package default to loopback
// (127.0.0.1:8099, :8555, :19191 x2, :19192 x2, :19292 x2, :19300, :20219), and
// the three true-by-default bools are all safety-positive (auto-burn x2 erases
// the on-chain copy; privacy keeps the operator from learning who talks to whom).
// So the bar is not false because a default is dangerous -- it was false because
// NOTHING MEASURED the defaults. Only three spot pins existed
// (TestWebProxyDisabledByDefault, TestRelayDenyByDefaultE2E,
// TestCheckBindRefusesNetworkBindWithoutToken), and none of them would notice a
// NEW subcommand shipping `-listen 0.0.0.0:19191`.
//
// That is the ABSENT-vs-ZERO shape this repo keeps closing, on the defaults
// axis: three passing pins read as "the defaults are checked", while a fourth
// surface arriving unchecked changes nothing red.
//
// WHAT THIS CENSUS DOES
// ---------------------
// Every `"listen"` string default registered anywhere in this package must
// satisfy safehttp.HostIsLoopback. `0.0.0.0:port` and a bare `:port` both bind
// ALL interfaces and are refused by that helper, which is the same predicate the
// running code uses to decide whether a token is required -- so the census and
// the enforcement cannot disagree about what "loopback" means.
//
// A bare IP or hostname with no port is a real bind address too (net.Listen
// accepts "0.0.0.0"), so the value is checked as-is when SplitHostPort fails;
// that branch is what stops a `-listen 0.0.0.0` registration from passing.
//
// THE COUNT IS PINNED, deliberately. A parser that silently stops finding
// registrations would report "no violations" forever, which is the failure this
// file exists to prevent. Ten is the measured total; a new surface raises the
// pin and makes the author look at it, and a surface being deleted lowers it and
// says so.
//
// NOT CLAIMED: that loopback-by-default makes bar 5 TRUE. It does not. A user
// can still pass `-listen 0.0.0.0:19191` and, on a bind with no token, is warned
// rather than refused on some paths. This file pins the DEFAULT posture only;
// the token requirement at bind time is CheckBind's job and has its own pins.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/safehttp"
)

// listenCensusPinnedSites is the number of `-listen` registrations measured in
// this package on 2026-12-07. Raising it is a review act; lowering it means a
// bind surface was removed.
const listenCensusPinnedSites = 10

// listenSite is one registration found by the census.
type listenSite struct {
	pos      string // file:line
	default_ string
}

// scanListenDefaults returns every `"listen"` string-flag registration in src,
// in source order. A PURE FUNCTION of the source text, so the control below can
// hand it a mutated copy and require it to notice.
//
// It reads the AST rather than grepping so a mention of `-listen` in a comment
// or a usage string is not mistaken for a registration -- the same distinction
// the retention census on this lane had to make.
func scanListenDefaults(src, filename string) ([]listenSite, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []listenSite
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil || sel.Sel.Name != "String" {
			return true
		}
		// First argument must be the literal flag name "listen".
		if len(call.Args) < 2 {
			return true
		}
		nameLit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || nameLit.Kind != token.STRING {
			return true
		}
		name, err := strconv.Unquote(nameLit.Value)
		if err != nil || name != "listen" {
			return true
		}
		// Second argument is the default. A non-literal default (a const, a
		// variable) is invisible to this census, so it is reported rather than
		// skipped: an unreadable default is not a safe default.
		def, ok := call.Args[1].(*ast.BasicLit)
		if !ok || def.Kind != token.STRING {
			out = append(out, listenSite{
				pos:      filename + ":" + listenCensusItoa(fset.Position(call.Pos()).Line),
				default_: "<non-literal default: not checkable>",
			})
			return true
		}
		value, err := strconv.Unquote(def.Value)
		if err != nil {
			value = def.Value
		}
		out = append(out, listenSite{
			pos:      filename + ":" + listenCensusItoa(fset.Position(call.Pos()).Line),
			default_: value,
		})
		return true
	})
	return out, nil
}

// itoa avoids pulling fmt into the hot path of a diagnostic helper.
func listenCensusItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// packageGoFiles returns this package's non-test sources, sorted.
func packageGoFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("cannot read cmd/spore: %v", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		if strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

// censusListenDefaults walks every source file in the package.
func censusListenDefaults(t *testing.T) []listenSite {
	t.Helper()
	var all []listenSite
	for _, name := range packageGoFiles(t) {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		sites, err := scanListenDefaults(string(src), name)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		all = append(all, sites...)
	}
	return all
}

// THE GUARD: no `-listen` default in this package binds beyond loopback.
func TestEveryListenDefaultBindsLoopbackOnly(t *testing.T) {
	sites := censusListenDefaults(t)

	var offenders []string
	for _, s := range sites {
		if s.default_ == "<non-literal default: not checkable>" {
			offenders = append(offenders, s.pos+" has a non-literal default, "+
				"so this census cannot tell whether it is loopback")
			continue
		}
		if !safehttp.HostIsLoopback(s.default_) {
			offenders = append(offenders, s.pos+" registers -listen with "+
				"default "+strconv.Quote(s.default_)+", which binds beyond "+
				"loopback (product bar 5: a default must not be an unsafe state)")
		}
	}
	if len(offenders) > 0 {
		t.Fatalf("unsafe -listen default(s):\n  %s", strings.Join(offenders, "\n  "))
	}
}

// THE COUNT PIN: the census must still be finding every registration.
func TestTheListenCensusFindsEveryRegistration(t *testing.T) {
	sites := censusListenDefaults(t)
	if len(sites) != listenCensusPinnedSites {
		var got []string
		for _, s := range sites {
			got = append(got, s.pos+"="+s.default_)
		}
		t.Fatalf("the listen census found %d registration(s), want %d: %v\n"+
			"  A surface was added (look at its default) or removed (update the "+
			"pin); a census finding FEWER than exist is how this guard goes "+
			"vacuous while reporting no violations",
			len(sites), listenCensusPinnedSites, got)
	}
}

// CONTROL 1: the SAME scanner must flag a default that binds everywhere. Without
// this, "no offenders" could mean "the scanner read nothing".
func TestControlTheCensusCatchesAnAllInterfacesDefault(t *testing.T) {
	// A real registration, mutated. Every other byte is identical, so the only
	// difference between pass and fail is the default value itself.
	const src = `package main
func f(fs *flag.FlagSet) { listen := fs.String("listen", "0.0.0.0:19191", "x"); _ = listen }
`
	sites, err := scanListenDefaults(src, "mutant.go")
	if err != nil {
		t.Fatalf("parse mutant: %v", err)
	}
	if len(sites) != 1 {
		t.Fatalf("the scanner found %d registration(s) in the mutant, want 1, so "+
			"it cannot be reading registrations at all: %+v", len(sites), sites)
	}
	if got := sites[0].default_; got != "0.0.0.0:19191" {
		t.Fatalf("the scanner read the default as %q, so it is not reading the "+
			"second argument", got)
	}
	if safehttp.HostIsLoopback(sites[0].default_) {
		t.Fatalf("HostIsLoopback accepts 0.0.0.0:19191, so the predicate the " +
			"guard rests on is wrong and every green above is meaningless")
	}
}

// CONTROL 2: a port-only default (all interfaces) and a bare all-interfaces
// host must both be caught -- the two shapes most likely to slip past a
// SplitHostPort-based check.
func TestControlTheCensusCatchesPortOnlyAndBareAllInterfaces(t *testing.T) {
	for _, bad := range []string{":19191", "0.0.0.0", "::", "[::]:19191"} {
		if safehttp.HostIsLoopback(bad) {
			t.Errorf("HostIsLoopback(%q) = true, but it binds beyond loopback; "+
				"the guard would pass a dangerous default", bad)
		}
	}
	// And the positives, so this control cannot pass by rejecting everything.
	for _, good := range []string{"127.0.0.1:19191", "localhost:8099", "[::1]:8555"} {
		if !safehttp.HostIsLoopback(good) {
			t.Errorf("HostIsLoopback(%q) = false, so the guard would reject a "+
				"safe default", good)
		}
	}
}

// CONTROL 3: the AST reader must not count a registration named in a comment or
// a usage string.
func TestControlTheCensusIgnoresProseAboutListen(t *testing.T) {
	const withProse = `package main
// this comment mentions fs.String("listen", "0.0.0.0:1", "")
const usage = ` + "`-listen 0.0.0.0:19191 binds everything`" + `
func f(fs *flag.FlagSet) { listen := fs.String("listen", "127.0.0.1:1", ""); _ = listen }
`
	sites, err := scanListenDefaults(withProse, "prose.go")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(sites) != 1 {
		t.Fatalf("the census counted %d registration(s) where only one exists, "+
			"so it is matching text rather than reading the AST: %+v",
			len(sites), sites)
	}
	if sites[0].default_ != "127.0.0.1:1" {
		t.Fatalf("the census read %q instead of the real registration",
			sites[0].default_)
	}
}

// CONTROL 4: a non-literal default must be REPORTED, not skipped. A default
// behind a const is one this census cannot verify, and silently passing it would
// let a helper constant carry an all-interfaces address.
func TestControlANonLiteralDefaultIsReportedNotSkipped(t *testing.T) {
	const src = `package main
const defaultListen = "0.0.0.0:19191"
func f(fs *flag.FlagSet) { listen := fs.String("listen", defaultListen, ""); _ = listen }
`
	sites, err := scanListenDefaults(src, "const.go")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(sites) != 1 {
		t.Fatalf("the census dropped a non-literal default entirely (%d sites), "+
			"so a const could carry an all-interfaces address invisibly: %+v",
			len(sites), sites)
	}
	if sites[0].default_ != "<non-literal default: not checkable>" {
		t.Fatalf("a non-literal default was read as %q rather than reported as "+
			"uncheckable", sites[0].default_)
	}
}
