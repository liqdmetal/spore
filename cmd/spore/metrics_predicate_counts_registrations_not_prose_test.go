package main

// The roadmap's `metrics` predicate counted PROSE as a shipped endpoint.
//
// # WHAT WAS MEASURED
//
// ROADMAP-PRODUCTION.md §10 lists `metrics` as still open, "zero `/metrics`
// handlers in `cmd/spore`". `metricsHandlersInSpore` polices that sentence and
// decides the item is shipped the moment any non-test file in the package
// contains the literal `"/metrics"`:
//
//	if strings.Contains(string(b), `"/metrics"`) { hits = append(hits, e.Name()) }
//
// MEASURED 2026-12-08 at 8e274bb on a one-file fixture tree:
//
//	package main
//	// TODO: add a /metrics endpoint later.
//	const metricsNote = "/metrics"
//
// This was returned as a registered handler with zero calls to HandleFunc,
// Handle, ServeMux or HandlePattern anywhere in the file. So a comment saying
// the endpoint is NOT built closes the roadmap's last open item: the census
// then demands `metrics` be struck from the open list, and a reviewer who checks
// the tree finds nothing to scrape.
//
// This is the same defect class as the rest of this file, one layer in. The
// scope fix before it ("read the whole package, not main.go alone") narrowed
// WHERE the predicate looks and left HOW it matches untouched; a predicate that
// a comment satisfies reports work nobody did, and a green guard over absent
// work is worse than a red one.
//
// # WHAT THE GUARD NOW REQUIRES
//
// A registration, parsed rather than grepped: an AST call to Handle, HandleFunc,
// HandlePattern or ServeMux taking `/metrics` as a string-literal argument. A
// comment cannot be an argument, and neither can a constant that is merely
// declared.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// proseOnly registers NOTHING. It carries the literal twice, in a comment and
// in a constant, which is what the pre-fix predicate matched.
const proseOnly = `package main

// TODO: add a /metrics endpoint later.
const metricsNote = "/metrics"
`

// proseWithStringVar mentions the route without ever registering it.
const proseWithStringVar = `package main

var route = "/metrics"

func describe() string { return "serves " + route }
`

// realRegistration is the shape the item actually needs.
const realRegistration = `package main

func mount(mux *http.ServeMux) {
	mux.HandleFunc("/metrics", metricsHandler)
}
`

// registeredElsewhere proves the match is scoped to the route argument and not
// to the call: a handler function named in a register call for a DIFFERENT path
// is not a /metrics endpoint.
const registeredElsewhere = `package main

func mount(mux *http.ServeMux) {
	mux.HandleFunc("/healthz", metricsHandler)
}

const metricsNote = "/metrics"
`

// preFixMatches is the shipped predicate before this change, kept here so the
// control measures the OLD behaviour rather than a story about it.
func preFixMatches(src []byte) bool {
	return strings.Contains(string(src), `"/metrics"`)
}

// writePackageTree builds a `cmd/spore` holding exactly one non-test .go file
// with the given contents, under a root the predicate can be pointed at.
func writePackageTree(t *testing.T, name, contents string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "cmd", "spore")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o644); err != nil {
		t.Fatalf("write %s/%s: %v", dir, name, err)
	}
	return root
}

// TestAMetricsCommentIsNotAShippedEndpoint is THE GUARD.
//
// It fails on the pre-change tree: `metricsHandlersInSpore` there returns this
// file as a handler, so `metricsAreShipped` becomes true and the roadmap's open
// item is read as done.
func TestAMetricsCommentIsNotAShippedEndpoint(t *testing.T) {
	root := writePackageTree(t, "notes.go", proseOnly)

	if got := metricsHandlersInSpore(t, root); len(got) != 0 {
		t.Fatalf("a file whose only mentions of the route are a COMMENT and a "+
			"constant was counted as %v. The roadmap's `metrics` item is then "+
			"recorded as shipped on the strength of prose, and an operator who "+
			"scrapes the box finds no endpoint", got)
	}
	if metricsRegistersInSource(t, "notes.go", []byte(proseOnly)) {
		t.Fatal("metricsRegistersInSource accepted prose as a registration")
	}
}

// TestTheRouteNamedInAStringVariableIsNotARegistration covers the second prose
// shape: the route stored in a variable and used, never mounted.
func TestTheRouteNamedInAStringVariableIsNotARegistration(t *testing.T) {
	root := writePackageTree(t, "route.go", proseWithStringVar)
	if got := metricsHandlersInSpore(t, root); len(got) != 0 {
		t.Fatalf("a route held in a variable and never registered was counted "+
			"as %v; nothing in that file can serve a request", got)
	}
}

// TestARealRegistrationIsFound is the other direction and it is not optional.
//
// Narrowing a predicate is only safe if it still sees the work it exists to
// notice. If this arm went green vacuously -- because the matcher stopped
// recognising registrations at all -- then the guard above would pass on every
// tree forever and the open item could never close honestly.
func TestARealRegistrationIsFound(t *testing.T) {
	root := writePackageTree(t, "metrics.go", realRegistration)
	got := metricsHandlersInSpore(t, root)
	if len(got) != 1 || got[0] != "metrics.go" {
		t.Fatalf("a real mux.HandleFunc(\"/metrics\", ...) was not counted as a "+
			"shipped endpoint (got %v), so this predicate can never notice the "+
			"work and the guard above bounds nothing", got)
	}
}

// TestARegistrationForAnotherPathDoesNotCount keeps the route scope honest.
func TestARegistrationForAnotherPathDoesNotCount(t *testing.T) {
	root := writePackageTree(t, "other.go", registeredElsewhere)
	if got := metricsHandlersInSpore(t, root); len(got) != 0 {
		t.Fatalf("a /healthz registration in a file that also names /metrics in "+
			"a constant was counted as %v; the match is reading the call, not "+
			"the route", got)
	}
}

// TestControlThePreFixPredicateWasSatisfiedByProse is the by-value control.
//
// It asserts what the OLD code actually did -- not the worse behaviour the fix's
// story implies -- so the defect this commit records is reproducible.
func TestControlThePreFixPredicateWasSatisfiedByProse(t *testing.T) {
	for name, src := range map[string]string{
		"a comment and a constant": proseOnly,
		"a route in a variable":    proseWithStringVar,
		"a /healthz registration":  registeredElsewhere,
	} {
		if !preFixMatches([]byte(src)) {
			t.Fatalf("%s: the pre-fix predicate did NOT match this source, so "+
				"it is not the artefact this control claims", name)
		}
	}
	// And the pre-fix matcher matched the real registration too -- the fix is
	// not "stop seeing registrations", it is "stop seeing only the literal".
	if !preFixMatches([]byte(realRegistration)) {
		t.Fatal("the pre-fix predicate missed a real registration, which is a " +
			"different defect than the one being fixed")
	}
}

// TestTheShippedTreeStillReportsMetricsOpen pins the honest state of §10.
//
// The roadmap says `metrics` is open. This tree must agree: if a real endpoint
// ever lands, this arm reddens and the item moves to shipped in the same commit
// that ships it -- which is exactly what the census above demands.
func TestTheShippedTreeStillReportsMetricsOpen(t *testing.T) {
	root := filepath.Dir(roadmapPath(t))
	if hits := metricsHandlersInSpore(t, root); len(hits) != 0 {
		t.Fatalf("this tree registers %v, but ROADMAP-PRODUCTION.md §10 still "+
			"lists `metrics` as open. Move the item to shipped in the same "+
			"commit that ships the endpoint", hits)
	}
}
