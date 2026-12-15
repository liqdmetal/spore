package main

// The roadmap's "still open" list has to be a measurement, not a memory.
//
// MEASURED 2026-11-28 at 86d8846, against this tree: `ROADMAP-PRODUCTION.md` §10
// carried the sentence
//
//	P0 items 4/10 still open. XMR honest-or-off decision, DoS caps on
//	channel box, `spore doctor`, metrics, Tor/proxy support, fuzz targets.
//
// Four of those six are NOT open, and the sentence names them anyway:
//
//	spore doctor   cmd/spore/main.go dispatches `case "doctor"` and
//	               doctorcmd.go holds 4 real checks (config, listen port,
//	               key files, ...), with 4 test files behind them.
//	channel caps   internal/channel/channel.go declares 9 Max* bounds
//	               (MaxLines, MaxPollBytes, MaxRooms, MaxPresence, MaxDataLen,
//	               MaxSenderLen, MaxAddrLen, MaxNameLen, MaxSaveEvery), with 40
//	               references to them, and doscost_test.go + load_caps_test.go
//	               exist specifically to police them.
//	fuzz targets   20 `func Fuzz` targets are tracked in the tree.
//	XMR            billxmr.go ships and bill watch states the honest limit in
//	               its own operator log line: "XMR MODE IS EXPERIMENTAL — one
//	               live round trip completed 2026-10-27/28 ... but no real
//	               payment has arrived on a per-order subaddress". That is the
//	               decision this item asked for, written where the operator
//	               reads it.
//
// Two really are open, and this test keeps them open: `metrics` (zero /metrics
// handlers anywhere) and Tor/proxy support (zero socks5 or x/net/proxy files).
//
// WHY THIS IS A DEFECT AND NOT A COSMETIC DRIFT: a stale "open" list reads as
// capacity that does not exist. Work gets re-done, or worse, a reviewer trusts
// the doc over the tree and reports gaps that are closed. It is the same class
// as the HF4 finding list, where six of six "open" findings turned out to sit
// inside one uncommitted patch — the doc was the last thing anyone updated.
//
// The census is deliberately PREDICATE-BASED. It does not compare the sentence
// to a stored copy of itself (that would only catch edits, not reality); it
// measures the tree and fails when the document disagrees with it, in either
// direction: a shipped item still listed as open, or an item dropped from the
// list while its predicate says the work is absent.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// roadmapPath walks up from the test's working directory to the repo root.
func roadmapPath(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 6; i++ {
		p := filepath.Join(dir, "ROADMAP-PRODUCTION.md")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("ROADMAP-PRODUCTION.md not found above %s", dir)
	return ""
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	root := filepath.Dir(roadmapPath(t))
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// openItemsLine returns the §10 bullet that lists what is still open, JOINED
// across its continuation lines, plus the lowercase form for matching.
//
// The joining is not a convenience: MEASURED 2026-11-28, the first version read
// ONE line, and the moment this bullet was corrected to a wrapped multi-line
// form the guard reported "the roadmap stopped naming `metrics` as open" — a
// false finding caused entirely by the reader, not the document. A parser that
// silently sees only the first line of a wrapped bullet reads a different
// document than the one on disk.
// openListSegment returns just the part of the §10 bullet that names what is
// STILL OPEN, cutting the explanatory clauses that follow.
//
// MEASURED 2026-11-28: the first version searched the whole bullet, so once the
// bullet was corrected it flagged itself — the corrected text explains what was
// removed ("REMOVED because the tree measures them done: `spore doctor` ...
// fuzz targets"), and a substring search cannot tell "listed as open" from
// "named as shipped". A census that cannot separate a claim from a correction
// punishes the correction.
func openListSegment(t *testing.T, lower string) string {
	t.Helper()
	// Everything after "still open" and before the correction marker is the
	// open list. When there is no marker, the whole bullet is the list.
	i := strings.Index(lower, "still open")
	if i < 0 {
		i = 0
	}
	seg := lower[i:]
	for _, cut := range []string{"removed because", "shipped because", "no longer open"} {
		if j := strings.Index(seg, cut); j >= 0 {
			seg = seg[:j]
		}
	}
	return seg
}

func openItemsLine(t *testing.T, doc string) (line, items string) {
	t.Helper()
	lines := strings.Split(doc, "\n")
	for i, l := range lines {
		if !strings.Contains(l, "P0 items") || !strings.Contains(l, "still open") {
			continue
		}
		bullet := []string{l}
		// A markdown list item continues while the next line is indented and
		// does not itself start a new list item.
		for j := i + 1; j < len(lines); j++ {
			next := lines[j]
			if strings.TrimSpace(next) == "" {
				break
			}
			if !strings.HasPrefix(next, " ") && !strings.HasPrefix(next, "\t") {
				break
			}
			if strings.HasPrefix(strings.TrimSpace(next), "- ") {
				break
			}
			bullet = append(bullet, strings.TrimSpace(next))
		}
		joined := strings.Join(bullet, " ")
		return joined, strings.ToLower(joined)
	}
	t.Fatalf("the roadmap no longer states which P0 items are open; a status " +
		"section that cannot be checked is the thing this test exists to stop")
	return "", ""
}

// fuzzDeclRe matches a top-level `func Fuzz...` DECLARATION, never the phrase
// inside a comment or a string literal.
var fuzzTargetDeclRe = regexp.MustCompile(`(?m)^func Fuzz`)

// countFuzzTargets counts `func Fuzz` DECLARATIONS in tracked .go files.
//
// MEASURED 2026-12-15: strings.Count(body, "func Fuzz") reported 42 at this
// HEAD while the tree declares 24. The extra 18 were comments and string
// literals -- including the pins that quote the phrase to describe this very
// defect -- so the census counted its own prose. A count that grows when a
// comment is added is not a population.
func countFuzzTargets(t *testing.T) int {
	t.Helper()
	root := filepath.Dir(roadmapPath(t))
	n := 0
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // an unreadable path is not a fuzz target
		}
		if info.IsDir() {
			base := info.Name()
			if base == ".git" || base == "target" || base == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		n += len(fuzzTargetDeclRe.FindAll(b, -1))
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return n
}

// --------------------------------------------------------------------- guards

// The predicates below are the tree-side half of the claim. Each returns true
// when the work is PRESENT, so the guard reads naturally against the doc.

func doctorIsShipped(t *testing.T) bool {
	t.Helper()
	main := readRepoFile(t, filepath.Join("cmd", "spore", "main.go"))
	if !strings.Contains(main, `case "doctor"`) {
		return false
	}
	cmd := readRepoFile(t, filepath.Join("cmd", "spore", "doctorcmd.go"))
	return strings.Count(cmd, "\nfunc doctor") >= 1
}

func channelCapsAreShipped(t *testing.T) bool {
	t.Helper()
	src := readRepoFile(t, filepath.Join("internal", "channel", "channel.go"))
	fields := 0
	for _, line := range strings.Split(src, "\n") {
		// A cap field is `MaxSomething int` or `MaxSomething time.Duration`,
		// usually with a trailing comment, so cut the comment before matching.
		code := line
		if i := strings.Index(code, "//"); i >= 0 {
			code = code[:i]
		}
		trimmed := strings.TrimSpace(code)
		if !strings.HasPrefix(trimmed, "Max") {
			continue
		}
		if strings.HasSuffix(trimmed, "int") ||
			strings.HasSuffix(trimmed, "time.Duration") {
			fields++
		}
	}
	if fields < 4 {
		return false
	}
	root := filepath.Dir(roadmapPath(t))
	for _, name := range []string{"doscost_test.go", "load_caps_test.go"} {
		if _, err := os.Stat(filepath.Join(root, "internal", "channel", name)); err != nil {
			return false
		}
	}
	return true
}

func fuzzTargetsAreShipped(t *testing.T) bool {
	t.Helper()
	return countFuzzTargets(t) >= 10
}

func xmrDecisionIsStated(t *testing.T) bool {
	t.Helper()
	// A DECISION is a statement in a document an operator or reviewer reads, not
	// a log line the code happens to print. MEASURED 2026-11-28: billcmd.go does
	// print "XMR MODE IS EXPERIMENTAL" plus the honest limit (one live round
	// trip 2026-10-27/28, no real per-order payment yet), but no document records
	// the decision, and ROADMAP.md still carries XMR live-verify as a pending
	// item that needs a real monero-wallet-rpc. So the honest-or-off decision is
	// NOT stated and this item stays open. An earlier draft of this predicate
	// accepted the log line and would have closed a decision that was never
	// made -- which is the exact overclaim this whole test exists to prevent.
	for _, rel := range []string{
		filepath.Join("docs", "XMR.md"),
		filepath.Join("docs", "MONERO.md"),
		filepath.Join("docs", "HONEST_LIMITS.md"),
	} {
		root := filepath.Dir(roadmapPath(t))
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			continue
		}
		s := strings.ToLower(string(b))
		if strings.Contains(s, "xmr") &&
			(strings.Contains(s, "decision") || strings.Contains(s, "off")) {
			return true
		}
	}
	return false
}

// metricsHandlersInSpore lists the non-test .go files in cmd/spore that register
// a `/metrics` handler.
//
// SCOPE IS THE WHOLE POINT. The roadmap's claim is PACKAGE-scoped — "zero
// `/metrics` handlers in `cmd/spore`" — so the predicate must read the package.
// MEASURED 2026-12-08 at 55809e4: the predicate read main.go ALONE, and a real
// `mux.HandleFunc("/metrics", ...)` in a new cmd/spore/metrics.go built clean
// (rc=0) while every arm of this census still passed. A handler in a second
// file is exactly how the endpoint would ship, so a main.go-only read bounds a
// narrower claim than the sentence makes and cannot see the work it exists to
// notice.
//
// AND A FILE IS STILL TOO WIDE. The scope fix left the MATCH as
// `strings.Contains(src, "\"/metrics\"")`, which a comment satisfies. MEASURED
// 2026-12-08 on a one-file fixture tree:
//
//	package main
//	// TODO: add a /metrics endpoint later.
//	const metricsNote = "/metrics"
//
// returned that file as a registered handler, with zero calls to HandleFunc,
// Handle or ServeMux anywhere in it. The roadmap's last open item would then
// read as SHIPPED on the strength of a prose mention, the census would demand
// `metrics` be struck from the open list, and a reviewer checking the tree
// would find no endpoint -- a guard satisfied by prose is a guard that reports
// work nobody did. So the match is a CALL now, parsed rather than grepped:
// `metricsRegistersInSource` accepts a file only when an AST call to
// Handle/HandleFunc/ServeMux takes `/metrics` as a literal argument.
// metricsHandlersInDir scans the non-test .go files of cmd/spore under root and
// returns the ones that REGISTER a `/metrics` handler.
//
// It returns an ERROR for any file it cannot open. That is the whole point of
// the split from `metricsHandlersInSpore`: an entry os.ReadDir lists but
// os.ReadFile cannot open used to be skipped with `continue`, so the package
// was counted as having no handler and the roadmap's `metrics` item read as
// OPEN on a measurement that never happened. Both directions of that error are
// the same defect; this is the direction that looks like diligence, because the
// census returns a confident zero rather than a complaint.
//
// MEASURED 2026-12-09 on DESKTOP-V52NF2O at blob ecbfcd0d, over two package
// trees differing ONLY in whether the registering file can be read. Both hold a
// file named metrics.go declaring mux.HandleFunc("/metrics", nil); in the second
// it is a broken symlink, so ReadDir lists it and ReadFile fails:
//
//	control, readable      -> [metrics.go]   (1 handler)
//	same name, unreadable  -> []             (0 handlers)
//
// The zero is not an observation, it is an absence wearing one.
func metricsHandlersInDir(t *testing.T, root string) ([]string, error) {
	t.Helper()
	dir := filepath.Join(root, "cmd", "spore")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	var hits []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") ||
			strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("read %s: %v -- this file could not be "+
				"read, so the metrics census cannot say whether the endpoint "+
				"shipped", e.Name(), err)
		}
		if metricsRegistersInSource(t, e.Name(), b) {
			hits = append(hits, e.Name())
		}
	}
	return hits, nil
}

func metricsHandlersInSpore(t *testing.T, root string) []string {
	t.Helper()
	hits, err := metricsHandlersInDir(t, root)
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

// metricsRegistersInSource reports whether one file actually REGISTERS a
// `/metrics` handler.
//
// Three things must hold, and each one alone was not enough:
//
//   - the literal `/metrics` appears, AND
//   - it is an argument to a call, not a comment or a constant, AND
//   - that call is a registration: a selector named Handle, HandleFunc,
//     HandlePattern or ServeMux.
//
// An unparseable file FAILS rather than being skipped. A predicate that shrugs
// at a file it cannot read answers "not shipped" for a file it never saw, which
// is the absence-as-zero shape this census exists to refuse.
func metricsRegistersInSource(t *testing.T, name string, src []byte) bool {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v -- the metrics census cannot read this file, so "+
			"it cannot say whether the endpoint shipped", name, err)
	}
	// A REGISTRATION IS NOT ALWAYS SPELLED AT THE CALL SITE, and this predicate
	// used to require that it was. MEASURED 2026-12-23 through the shipped
	// predicate on this package's own conventions:
	//
	//     const metricsPath = "/metrics"; mux.HandleFunc(metricsPath, h) -> false
	//     var   route       = "/metrics"; mux.Handle(route, h)           -> false
	//
	// Both mount the endpoint. The first is how this repository actually wires
	// routes -- see mailboxhost.go's `routes[name]` dispatch and the `rest ==
	// "/qr"` comparisons, and cmd/spore's own flag defaults -- so the census
	// reported "not shipped" for the most likely shape the work would take.
	//
	// The direction of that error is the dangerous one for THIS item: `metrics`
	// is the roadmap's last open P0 line, and a census that under-reports
	// registrations cannot tell an implementer who ships the endpoint that they
	// have; it keeps demanding the item stay open while the endpoint answers.
	// The no-literal-at-the-call-site rule was introduced to reject PROSE
	// (metrics_predicate_counts_registrations_not_prose_test.go), and prose is
	// refused here too: a constant that is never passed to a registration call
	// still counts for nothing, because the call has to happen.
	packageStrings := map[string]string{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Names) != len(vs.Values) {
				continue
			}
			for i, nm := range vs.Names {
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				packageStrings[nm.Name] = lit.Value
			}
		}
	}

	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "Handle", "HandleFunc", "HandlePattern", "ServeMux":
		default:
			return true
		}
		for _, arg := range call.Args {
			// A literal at the call site, or a package-level string constant
			// that resolves to the same route. The `"/metrics"` value is
			// compared as the parsed literal's source text, so the resolved
			// identifier must land on the same token.
			if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if lit.Value == `"/metrics"` {
					found = true
					return false
				}
				continue
			}
			if id, ok := arg.(*ast.Ident); ok {
				if packageStrings[id.Name] == `"/metrics"` {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func metricsAreShipped(t *testing.T) bool {
	t.Helper()
	return len(metricsHandlersInSpore(t, filepath.Dir(roadmapPath(t)))) > 0
}

func metricsIsOpen(t *testing.T) bool {
	t.Helper()
	return !metricsAreShipped(t)
}

// proxyFilesWithSupport lists the non-test .go files carrying Tor/proxy client
// support. This is the RAW EVIDENCE, not the verdict: on its own it was the
// defect below.
func proxyFilesWithSupport(t *testing.T, root string) []string {
	t.Helper()
	var hits []string
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			switch info.Name() {
			case ".git", "target", "vendor", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		s := string(b)
		if !strings.Contains(s, "socks5") && !strings.Contains(s, "x/net/proxy") {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			rel = p
		}
		hits = append(hits, rel)
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return hits
}

// torProxyIsShipped reports whether an operator can route spore's traffic
// through a proxy TODAY.
//
// MEASURED 2026-12-22 at a789ca7 — THIS PREDICATE WAS THE BUG. It used to be
// `len(proxyFilesWithSupport(...)) > 0`, i.e. "does any non-test file mention
// socks5". That answered a DIFFERENT QUESTION than the roadmap item asks, and
// it answered it YES: cmd/spore/doctortor.go carries a full SOCKS5 client
// (socks5Dialer/socks5Connect, ~470 lines). So the guard declared the doc stale
// and told the reader Tor/proxy support SHIPS, on the strength of a file that
// nothing reaches.
//
// What the tree actually measures. doctortor.go DEFINES runTorDoctor, and no
// production code CALLS it: `grep -rn 'runTorDoctor(' cmd/spore/` returns its
// definition and doctortor_test.go:305, nothing else. No `-tor`, `-tor-proxy`
// or `-tor-timeout` flag is registered anywhere (the doctor flagset registers
// priv/dir/listen/config/home/opk-pool/timeout/live/store/store-token/relay/
// json, and addChainFlags), so the SOCKS5 client is unreachable from the CLI.
// It came from 69eaeca, which DID wire all three flags and did call
// runTorDoctor from doctorcmd.go — and origin/main still has that wiring
// (doctorcmd.go there registers `tor := fs.Bool("tor", ...)`) while this branch
// does not. The merge dropped it and left the client orphaned.
//
// SO THE ITEM IS STILL OPEN, for a reason the doc did not state, and the
// verdict needs BOTH halves: proxy client code must exist AND something the
// operator can invoke must call it. A definition is not a route.
func torProxyIsShipped(t *testing.T) bool {
	t.Helper()
	root := filepath.Dir(roadmapPath(t))
	if len(proxyFilesWithSupport(t, root)) == 0 {
		return false // no proxy client code at all
	}
	return torProxyIsReachable(t, root)
}

// torProxyIsReachable reports whether a non-test file under root CALLS
// runTorDoctor. The call site is matched as `runTorDoctor(doctorTorOpts` so the
// definition (`func runTorDoctor(o doctorTorOpts)`) cannot satisfy it — the
// exact confusion that produced the false verdict above.
func torProxyIsReachable(t *testing.T, root string) bool {
	t.Helper()
	found := false
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			switch info.Name() {
			case ".git", "target", "vendor", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		if strings.Contains(string(b), "runTorDoctor(doctorTorOpts") {
			found = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return found
}

// droppedButAbsent names the §10 open items the sentence does NOT mention even
// though this tree has not shipped them. Empty means the doc is honest about
// what is missing.
//
// MEASURED 2026-12-08 at 55809e4: this covered `metrics` only. The sentence
// names a SECOND open item, `Tor/proxy support`, and it had NO predicate
// anywhere (grep for torProxy/TorProxy outside comments: 0 hits), so deleting
// it from the open list left every test green. A list that can lose an entry
// silently is not a measurement of the tree — which is the whole claim this
// file makes for itself in the comment above.
func droppedButAbsent(t *testing.T, doc string) []string {
	t.Helper()
	_, items := openItemsLine(t, doc)
	open := openListSegment(t, items)
	var missing []string
	if metricsIsOpen(t) && !strings.Contains(open, "metrics") {
		missing = append(missing, "metrics")
	}
	if !torProxyIsShipped(t) && !strings.Contains(open, "tor/proxy") {
		missing = append(missing, "tor/proxy")
	}
	return missing
}

// ------------------------------------------------------------------ the guard

type shippedItem struct {
	// needle is the lowercase fragment that names the item in the §10 sentence.
	needle  string
	present func(*testing.T) bool
}

// TestTheRoadmapDoesNotCallShippedWorkOpen fails while the doc lists work the
// tree already contains.
func TestTheRoadmapDoesNotCallShippedWorkOpen(t *testing.T) {
	doc, err := os.ReadFile(roadmapPath(t))
	if err != nil {
		t.Fatalf("read roadmap: %v", err)
	}
	_line, items := openItemsLine(t, string(doc))
	open := openListSegment(t, items)

	shipped := []shippedItem{
		{"spore doctor", doctorIsShipped},
		{"channel box", channelCapsAreShipped},
		{"fuzz targets", fuzzTargetsAreShipped},
		{"xmr", xmrDecisionIsStated},
		{"tor/proxy", torProxyIsShipped},
		{"metrics", metricsAreShipped},
	}

	var stale []string
	for _, it := range shipped {
		if !strings.Contains(open, it.needle) {
			continue // the doc does not claim this one is open
		}
		if it.present(t) {
			stale = append(stale, it.needle)
		}
	}
	if len(stale) > 0 {
		t.Errorf("§10 lists %d item(s) as still open that this tree already "+
			"ships: %v\n\nThe sentence is:\n  %s\n\nA stale open-list reads as "+
			"capacity that does not exist, so work gets re-done or a reviewer "+
			"reports gaps that are closed. Correct the sentence to what the tree "+
			"measures.", len(stale), stale, _line)
	}
}

// TestTheRoadmapDoesNotHideWorkThatIsAbsent is the other direction: an item the
// tree has NOT shipped must not vanish from the list, or the doc would claim
// progress it never made.
func TestTheRoadmapDoesNotHideWorkThatIsAbsent(t *testing.T) {
	doc, err := os.ReadFile(roadmapPath(t))
	if err != nil {
		t.Fatalf("read roadmap: %v", err)
	}
	if missing := droppedButAbsent(t, string(doc)); len(missing) > 0 {
		t.Errorf("§10 stopped naming %d open item(s) this tree has NOT shipped: %v\n\n"+
			"The doc would then read as progress it never made. Each item needs a "+
			"tree-side predicate (see droppedButAbsent) so the list cannot lose an "+
			"entry silently.", len(missing), missing)
	}
}

// ------------------------------------------------------------------- controls

// TestTheCensusCanSeeAShippedItem is the control that keeps the guard above
// honest: if the predicates could never report "present", the guard would pass
// on a tree where nothing had shipped and would bound nothing.
func TestTheCensusCanSeeAShippedItem(t *testing.T) {
	if !doctorIsShipped(t) {
		t.Fatalf("the doctor predicate reports absent, but cmd/spore/main.go " +
			"dispatches it — the harness cannot see shipped work, so the guard " +
			"above proves nothing")
	}
	if !fuzzTargetsAreShipped(t) {
		t.Fatalf("the fuzz predicate reports absent on a tree with %d targets",
			countFuzzTargets(t))
	}
}

// TestTheTorPredicateAsksWhetherTheClientIsREACHABLE is the control that keeps
// the re-pointed predicate honest, and it is the one arm that would have caught
// the original defect.
//
// MEASURED 2026-12-22 at a789ca7: this tree CARRIED a SOCKS5 client
// (cmd/spore/doctortor.go) and NOTHING PRODUCTION CALLED IT. So the two halves
// disagreed on the very same tree, and that disagreement is exactly what the old
// predicate `len(proxyFilesWithSupport(...)) > 0` could not see — it read the
// first half and reported the whole item SHIPPED. The lesson stands and is
// restated below rather than dropped: reachability is the subject, client code
// is only the topic.
//
// RE-POINTED 2026-12-22 at df68665, because the defect was FIXED: doctorcmd.go
// now registers -tor/-tor-proxy/-tor-timeout and calls runTorDoctor, and §10
// stopped listing Tor/proxy as open in the same commit. This arm pinned the
// DEFECT, and its own docstring carries the instruction for this moment — "if
// the behaviour improves, repoint the arm rather than delete it". So it now
// pins the SHIPPED state, in both directions, and still fails if the two halves
// drift apart again:
//
//   - the client disappears            -> an operator-reachable route is claimed
//     over no client at all
//   - the call site disappears         -> the roadmap says shipped while nothing
//     production calls the client (the
//     original defect, restored)
//   - the roadmap lists it open again  -> shipped work described as open
func TestTheTorPredicateAsksWhetherTheClientIsREACHABLE(t *testing.T) {
	root := filepath.Dir(roadmapPath(t))

	// The CLIENT half. If this fails, the arm has stopped describing a
	// reachability question and is describing an absent subject.
	if files := proxyFilesWithSupport(t, root); len(files) == 0 {
		t.Fatalf("no non-test .go file carries a socks5 or x/net/proxy reference, so "+
			"this control is no longer describing a reachability problem — it is "+
			"describing an absent client. Re-derive the roadmap sentence. tree=%s", root)
	}

	// The REACHABILITY half. This is the assertion whose direction flipped when
	// the defect was fixed; it must NEVER be deleted, only re-pointed, or the
	// next unwiring of the call site goes unnoticed.
	if !torProxyIsReachable(t, root) {
		t.Fatalf("no production file calls runTorDoctor(doctorTorOpts...), so the "+
			"SOCKS5 client in doctortor.go is unreachable from the CLI again. §10 "+
			"must then list Tor/proxy as OPEN in the same commit. "+
			"torProxyIsShipped=%v", torProxyIsShipped(t))
	}

	// The two halves must AGREE. `torProxyIsShipped` is the conjunction
	// (client present AND called); a tree where reachability is true but shipped
	// is false would mean the predicate has stopped reading reachability, which
	// is the topic-vs-subject defect this arm was built for.
	if !torProxyIsShipped(t) {
		t.Fatalf("the client is reachable from the CLI but torProxyIsShipped reports " +
			"NOT shipped — the predicate is reading something other than an " +
			"operator-reachable route. That is the original defect in reverse.")
	}

	// And the doc must have moved with it, or §10 is claiming capacity that
	// does not exist (the open direction) — checked here as well as in
	// TestTheRoadmapDoesNotCallShippedWorkOpen so this arm is self-contained.
	doc, err := os.ReadFile(roadmapPath(t))
	if err != nil {
		t.Fatalf("read roadmap: %v", err)
	}
	_, items := openItemsLine(t, string(doc))
	if strings.Contains(openListSegment(t, items), "tor/proxy") {
		t.Fatalf("the client is reachable from the CLI, so §10 must not list "+
			"Tor/proxy as still open; the sentence and the predicate move together "+
			"or the suite is red.\n\nThe sentence is:\n  %s", items)
	}
}

// TestANegativeControlCatchesThePreFixSentence proves the guard fails BY VALUE
// on the exact sentence this change replaced. The fixture is a literal because
// the document itself has been corrected; pinning a commit sha would also work,
// but this keeps the control readable next to the text it describes.
func TestANegativeControlCatchesThePreFixSentence(t *testing.T) {
	const preFix = "- **P0 items 4/10 still open.** XMR honest-or-off decision, " +
		"DoS caps on channel box, `spore doctor`, metrics, Tor/proxy support, " +
		"fuzz targets."

	_lower := strings.ToLower(preFix)

	var stale []string
	for _, it := range []shippedItem{
		{"spore doctor", doctorIsShipped},
		{"channel box", channelCapsAreShipped},
		{"fuzz targets", fuzzTargetsAreShipped},
		{"xmr", xmrDecisionIsStated},
	} {
		if strings.Contains(_lower, it.needle) && it.present(t) {
			stale = append(stale, it.needle)
		}
	}
	if len(stale) == 0 {
		t.Fatalf("the pre-fix sentence produced no offenders on this tree, so " +
			"the guard above could not have failed before the fix and bounds " +
			"nothing")
	}
	if len(stale) < 3 {
		t.Fatalf("the pre-fix sentence produced only %d offender(s) (%v); the "+
			"measured count was 3 (doctor, channel caps, fuzz)", len(stale), stale)
	}
}
