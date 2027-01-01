package main

// Product bar 5: "An ordinary user cannot configure it into an unsafe state by
// default."
//
// THE GAP THIS FILE CLOSES, MEASURED 2026-12-08
// ---------------------------------------------
// `listen_defaults_census_test.go` pins the DEFAULT of every `-listen`
// registration, and its own docstring states the other half of the posture in
// prose:
//
//	"the three true-by-default bools are all safety-positive (auto-burn x2
//	 erases the on-chain copy; privacy keeps the operator from learning who
//	 talks to whom)"
//
// That sentence is TRUE today and NOTHING MEASURED IT. Measured on this tree:
// cmd/spore carries 56 literal `fs.Bool` registrations, exactly three of which
// default to true --
//
//	e2cmd.go        auto-burn = true
//	mailboxhost.go  privacy   = true
//	main.go         auto-burn = true
//
// -- and no test would have gone red if a fourth one arrived switched on, or if
// one of these three were flipped to a dangerous default. That is the same
// ABSENT-vs-ZERO shape the listen census closed on the string axis: three
// passing pins plus a confident sentence read as "the defaults are checked",
// while a new dangerous surface arriving changes nothing red.
//
// A default-ON bool is the sharper half of bar 5, because the user cannot see
// it. A bad bind address is at least printed in the flag's own help text and
// shows up in netstat; a bad `-something=true` silently runs a behaviour nobody
// asked for. So this census REQUIRES justification rather than mere absence:
// every true-default must be named in `justifiedTrueDefaults` with a reason,
// and a new one fails the build until a human writes down why it is safe.
//
// WHAT THIS DOES NOT CLAIM
// ------------------------
// That an allowlisted true-default is safe in every configuration -- only that
// it was reviewed. The individual behaviours have their own pins
// (TestWatchAutoBurnsAfterDelivery, TestScanHubForcesAutoBurnOffAtWatchLevel,
// and the privacy tests in internal/fabric). This file pins the REVIEW, not the
// behaviour, and the review is the thing that would otherwise be silently lost.
//
// A non-literal default (`fs.Bool("x", someConst)`) is REPORTED, not skipped: an
// unreadable default is not a reviewed default. That mirrors the listen census
// deliberately, because the two disagreeing about what counts as visible would
// be worse than either gap.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// boolCensusPinnedTrueDefaults is the number of `fs.Bool(..., true, ...)`
// registrations measured in this package on 2026-12-08. Raising it is a review
// act: whichever surface you switched on, say why. Lowering it means a
// default-on behaviour was removed.
const boolCensusPinnedTrueDefaults = 3

// boolCensusPinnedSites is every literal bool-flag registration found, on or
// off. This is the anti-vacuity pin: a parser that silently stops finding
// registrations would report "nothing new is on" forever, which is the failure
// mode this file exists to prevent.
//
// MEASURED 2026-12-08: 57, and the 57th is the reason this census parses the AST
// rather than counting lines. A first draft pinned 56 from
// `grep -c 'fs\.Bool('`, and the scanner found one more:
//
//	cmd/spore/paniccmd.go:44  confirm := flg.Bool("confirm", false, ...)
//
// That registration uses a different *flag.FlagSet named `flg`, and it is no
// less a bool default for it. A grep keyed on the receiver name would have
// missed it silently and, worse, would keep missing the next one -- so this
// census matches ANY `<expr>.Bool(...)` call and lets the name check decide.
// The count is therefore 56 `fs.Bool` + 1 `flg.Bool`.
// MEASURED 2026-12-08 at a8830e0: 59, up from 57 by TWO. Both additions are the
// same flag on the same two surfaces, `-allow-plaintext`, and both default to
// FALSE -- so boolCensusPinnedTrueDefaults is unchanged at 3 and the default-on
// population is untouched. They are registered because bar 5's TLS half was
// closed: a non-loopback bind with no -cert is now REFUSED rather than warned
// about, and a refusal with no stated way through would outlaw the documented
// "TLS terminates in front of this process" deployment. The flag is that way
// through, and its own help text calls itself destructive to confidentiality so
// an operator meets the cost at the moment they are asked.
// MEASURED 2026-12-06 on the origin/main merge: 60, up from 59 by ONE,
// `-exit-code` on `continuity status`. It defaults to FALSE, so the default-on
// population is untouched. It exists so a scheduler can branch on DUE SOON /
// RELEASABLE without parsing human text; the census matched it the moment the
// surface landed, which is the guard working as intended.
// MEASURED 2026-12-22: 61, up from 60 by ONE, `-tor` on `spore doctor`. It
// defaults to FALSE, so the default-on population is untouched -- the carrier
// probes are network work and a plain `spore doctor` must still contact
// nothing. It is registered because the usage block and doctortor.go both
// documented `spore doctor -tor` while no flag existed, so the command died on
// its own advertised flag (measured: "flag provided but not defined: -tor").
// Its own help text calls itself destructive to confidentiality so
// an operator meets the cost at the moment they are asked.
// MEASURED 2026-12-10: 62, up from 61 by ONE, `-prune` on `msg receipts`. It
// defaults to FALSE, so the default-on population is untouched: pruning destroys
// records in the user's own money ledger and must never happen unless asked.
// It exists because roadmap P0-5 requires a retention policy the user controls,
// and the sibling store already had one (`mail purge -older-than`) while the
// money ledger had an append-only write path and no bound at all.
// MEASURED 2026-12-11: 63, up from 62 by ONE, `-expire` on `msg flush`. It
// defaults to FALSE, so the default-on population is untouched -- and that is
// the whole point of the flag. `msg compose` writes the pre-encryption body
// into the spool directory and only the SUCCESS branch of flush ever deletes
// it, so a draft whose send keeps failing, or one whose operator never runs
// flush at all, sits on disk in plaintext forever. The entry already carried a
// ttl_seconds field that NOTHING compared to a clock, which made the defect
// harder to see rather than easier. Removal is opt-in because this is the one
// store holding a message before it is encrypted: an unexplained absence is
// worse than a stale draft, so the default run only STATES the population.
// MEASURED 2026-12-14: 65, up from 63 by TWO, `-no-name` on `spore share` and
// `-info` on `spore fetch`. Both default to FALSE, so the default-on population
// is untouched. `-no-name` withholds the suggested file name from the sealed
// manifest; `-info` reads the manifest and fetches no piece. Neither writes,
// binds or contacts anything the command would not otherwise.
// MEASURED 2026-12-14: 66, up from 65 by ONE, `-print-topic` on `spore fetch`.
// It defaults to FALSE and, when set, contacts no store at all: it prints the
// holder topic derived from the ticket and stops.
// 72: spore route -submit defaults to false. Preview must never spend postage.
// 73: spore route -dero-outgoing defaults to false. Sender-side verification
// requires explicit selection and leaves the separate -submit gate in place.
const boolCensusPinnedSites = 73

// justifiedTrueDefaults names every bool that is ON unless the user says
// otherwise, with the reason its ON state is the safe one.
var justifiedTrueDefaults = map[string]string{
	"auto-burn": "erasing the on-chain copy after delivery is the posture T4 " +
		"(rottable at rest) and the product's own claim want; leaving it " +
		"behind means an attacker who later reads the chain reads the mail",
	"privacy": "a hosted mailbox that records senders by default leaks the " +
		"social graph to the operator, which is precisely the party the " +
		"protocol is meant not to trust",
}

// boolSite is one registration found by the census.
type boolSite struct {
	pos     string // file:line
	name    string
	on      bool // the literal default, when it is a literal
	literal bool // false when the default is an expression
}

// scanBoolDefaults returns every `fs.Bool("<name>", <default>, ...)` in src, in
// source order. A PURE FUNCTION of the source text so the controls below can
// hand it a mutated copy and require it to notice.
//
// AST rather than grep, for the same reason the listen census is: `-auto-burn`
// appears in help strings and comments, and a mention is not a registration.
func scanBoolDefaults(src, filename string) ([]boolSite, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []boolSite
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil || sel.Sel.Name != "Bool" {
			return true
		}
		if len(call.Args) < 2 {
			return true
		}
		nameLit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || nameLit.Kind != token.STRING {
			return true
		}
		name, uerr := strconv.Unquote(nameLit.Value)
		if uerr != nil {
			return true
		}
		site := boolSite{
			pos:  filename + ":" + boolCensusItoa(fset.Position(call.Pos()).Line),
			name: name,
		}
		// The default. `true`/`false` are predeclared identifiers, not basic
		// literals, so they arrive as *ast.Ident; anything else is an
		// expression this census cannot read and therefore will not excuse.
		if id, ok := call.Args[1].(*ast.Ident); ok && (id.Name == "true" || id.Name == "false") {
			site.literal = true
			site.on = id.Name == "true"
		}
		out = append(out, site)
		return true
	})
	return out, nil
}

// boolCensusItoa avoids pulling fmt into a diagnostic helper.
func boolCensusItoa(n int) string {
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

// censusBoolDefaults parses every non-test .go file in this package.
func censusBoolDefaults(t *testing.T) []boolSite {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	var sites []boolSite
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, rerr := os.ReadFile(name)
		if rerr != nil {
			t.Fatalf("read %s: %v", name, rerr)
		}
		found, serr := scanBoolDefaults(string(src), name)
		if serr != nil {
			t.Fatalf("parse %s: %v", name, serr)
		}
		sites = append(sites, found...)
	}
	return sites
}

// THE GUARD: nothing runs switched ON unless a human wrote down why.
func TestEveryTrueDefaultIsJustified(t *testing.T) {
	sites := censusBoolDefaults(t)
	var offenders []string
	for _, s := range sites {
		if !s.literal {
			offenders = append(offenders, s.pos+" registers -"+s.name+
				" with a non-literal default, so this census cannot tell whether "+
				"it is on (product bar 5: an invisible default is the unsafe one)")
			continue
		}
		if !s.on {
			continue
		}
		if _, ok := justifiedTrueDefaults[s.name]; !ok {
			offenders = append(offenders, s.pos+" registers -"+s.name+" defaulting "+
				"to TRUE with no entry in justifiedTrueDefaults; say why ON is the "+
				"safe state before shipping it")
		}
	}
	if len(offenders) > 0 {
		t.Fatalf("unjustified default-on flag(s):\n  %s", strings.Join(offenders, "\n  "))
	}
}

// THE COUNTER-PIN: an allowlist entry that no longer exists is stale policy, and
// stale policy is how an allowlist quietly stops meaning anything.
func TestNoJustifiedEntryIsStale(t *testing.T) {
	sites := censusBoolDefaults(t)
	live := map[string]bool{}
	for _, s := range sites {
		if s.literal && s.on {
			live[s.name] = true
		}
	}
	var stale []string
	for name := range justifiedTrueDefaults {
		if !live[name] {
			stale = append(stale, name)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Fatalf("justifiedTrueDefaults names flag(s) that are no longer "+
			"default-on: %v -- either the flag was removed (drop the entry) or it "+
			"was switched off (drop the entry and say so)", stale)
	}
}

// THE COUNT PINS: the census must still be finding the population.
func TestTheBoolCensusFindsEveryRegistration(t *testing.T) {
	sites := censusBoolDefaults(t)
	if len(sites) != boolCensusPinnedSites {
		var got []string
		for _, s := range sites {
			got = append(got, s.pos+" -"+s.name)
		}
		t.Fatalf("the bool census found %d registration(s), want %d:\n  %s\n"+
			"A surface was added (check its default) or removed (update the pin); "+
			"a census finding FEWER than exist is how this guard goes vacuous "+
			"while reporting no violations",
			len(sites), boolCensusPinnedSites, strings.Join(got, "\n  "))
	}
}

func TestTheTrueDefaultCountIsPinned(t *testing.T) {
	sites := censusBoolDefaults(t)
	on := 0
	for _, s := range sites {
		if s.literal && s.on {
			on++
		}
	}
	if on != boolCensusPinnedTrueDefaults {
		t.Fatalf("found %d default-ON flag(s), want %d -- a default-on surface "+
			"appeared or disappeared, and both are review acts",
			on, boolCensusPinnedTrueDefaults)
	}
}

// CONTROL 1: the same scanner must flag an unjustified default-on flag.
// Without this, "no offenders" could mean "the scanner read nothing".
func TestControlTheCensusCatchesADefaultOnFlag(t *testing.T) {
	const src = `package main
func f(fs *flag.FlagSet) { x := fs.Bool("leak-everything", true, "x"); _ = x }
`
	sites, err := scanBoolDefaults(src, "mutant.go")
	if err != nil {
		t.Fatalf("parse mutant: %v", err)
	}
	if len(sites) != 1 || !sites[0].on || !sites[0].literal {
		t.Fatalf("the scanner did not read the mutant registration: %+v", sites)
	}
	if _, ok := justifiedTrueDefaults[sites[0].name]; ok {
		t.Fatal("the control flag is allowlisted, so this control proves nothing")
	}
}

// CONTROL 2: a default-OFF flag must NOT be reported. A guard that flags both
// directions would force every bool to be allowlisted and stop meaning anything.
func TestControlADefaultOffFlagIsNotAnOffender(t *testing.T) {
	const src = `package main
func f(fs *flag.FlagSet) { x := fs.Bool("auto-burn", false, "x"); _ = x }
`
	sites, err := scanBoolDefaults(src, "mutant.go")
	if err != nil {
		t.Fatalf("parse mutant: %v", err)
	}
	if len(sites) != 1 || sites[0].on {
		t.Fatalf("a default-off registration was read as on: %+v", sites)
	}
}

// CONTROL 3: a non-literal default is reported rather than excused. This is the
// branch that stops `fs.Bool("x", someConst)` from passing as reviewed.
//
// Named distinctly from the listen census's own non-literal control: both files
// are in package main, so a shared name is a redeclaration and the package does
// not compile. Measured 2026-12-08 — the first draft of this file reused
// TestControlANonLiteralDefaultIsReportedNotSkipped and `go vet` failed with
// "redeclared in this block" before a single arm ran.
func TestControlABoolNonLiteralDefaultIsReportedNotSkipped(t *testing.T) {
	const src = `package main
func f(fs *flag.FlagSet) { x := fs.Bool("anything", cfgDefault(), "x"); _ = x }
`
	sites, err := scanBoolDefaults(src, "mutant.go")
	if err != nil {
		t.Fatalf("parse mutant: %v", err)
	}
	if len(sites) != 1 {
		t.Fatalf("the scanner dropped a non-literal registration instead of "+
			"reporting it: %+v", sites)
	}
	if sites[0].literal {
		t.Fatal("a call expression was read as a literal default")
	}
}

// CONTROL 4: a mention in prose is not a registration. Both censuses in this
// package parse the AST for this reason, and the controls should say so.
func TestControlProseAboutABoolIsNotARegistration(t *testing.T) {
	const src = `package main
// f would register fs.Bool("auto-burn", true, "x") if it were uncommented.
func f() { _ = "fs.Bool(\"auto-burn\", true, \"just a string\")" }
`
	sites, err := scanBoolDefaults(src, "mutant.go")
	if err != nil {
		t.Fatalf("parse mutant: %v", err)
	}
	if len(sites) != 0 {
		t.Fatalf("prose or a string literal was counted as a registration: %+v", sites)
	}
}
