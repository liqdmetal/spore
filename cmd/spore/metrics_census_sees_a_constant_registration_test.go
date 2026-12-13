package main

// THE CENSUS THAT DECIDES WHETHER THE ROADMAP'S LAST OPEN P0 ITEM IS OPEN COULD
// NOT SEE THE SHAPE THE WORK WOULD TAKE.
//
// `metricsRegistersInSource` is the predicate behind `metricsAreShipped`, which
// is what `TestRoadmapOpenItemsMatchTheTree` consults to decide whether the
// roadmap's `metrics` line must still be listed as open. It required the route to
// be a STRING LITERAL at the registration call site.
//
// MEASURED 2026-12-23 through the shipped predicate, on this package's own
// wiring conventions:
//
//	const metricsPath = "/metrics"; mux.HandleFunc(metricsPath, h) -> false
//	var   route       = "/metrics"; mux.Handle(route, h)           -> false
//
// Both mount a working endpoint. This repository wires routes exactly that way
// -- cmd/spore/mailboxhost.go dispatches on `routes[name]`, and the flag and
// path handling across cmd/spore are full of package-level string constants --
// so the single most likely implementation of this item was invisible to the
// census that exists to notice it.
//
// WHY THAT DIRECTION IS THE DANGEROUS ONE. The earlier fixes to this predicate
// both closed a FALSE POSITIVE: a comment or a never-mounted constant made the
// item read SHIPPED (metrics_predicate_counts_registrations_not_prose_test.go).
// This is the opposite failure and it survives those guards, because refusing
// to resolve an identifier is exactly what makes prose fail. A census that
// under-reports cannot tell an implementer who ships the endpoint that they
// have; it keeps demanding the roadmap line stay open while the endpoint
// answers, and the roadmap's own honesty claim is inverted.
//
// WHAT THE FIX REQUIRES, AND WHAT IT MUST STILL REFUSE. A package-level
// `const`/`var` whose value is the literal `"/metrics"` resolves when it is
// passed to a Handle/HandleFunc/HandlePattern/ServeMux call. Prose still counts
// for nothing: the call has to happen, and a constant that is only mentioned in
// a comment or returned from a function still registers nothing. Both are
// pinned below, so the fix cannot be satisfied by sliding back to a bare
// substring match.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// constRegistration mounts /metrics through a package-level const.
const constRegistration = `package main

import "net/http"

const metricsPath = "/metrics"

func wire(mux *http.ServeMux) {
	mux.HandleFunc(metricsPath, metricsHandler)
}
`

// varRegistration is the same shape with `var`.
const varRegistration = `package main

import "net/http"

var route = "/metrics"

func wire(mux *http.ServeMux) {
	mux.Handle(route, metricsHandler)
}
`

// constNeverMounted is the prose case one step further: the constant exists and
// is USED, just not as a route. A fix that resolves identifiers without
// requiring the registration call would count this.
const constNeverMounted = `package main

const metricsPath = "/metrics"

func describe() string { return "serves " + metricsPath }
`

// constDifferentRoute holds a constant that resolves to another path, so the
// call happens with a resolvable identifier that is the wrong route.
const constDifferentRoute = `package main

import "net/http"

const healthPath = "/healthz"

func wire(mux *http.ServeMux) {
	mux.HandleFunc(healthPath, healthHandler)
}
`

// TestARegistrationThroughAConstantIsShipped is THE GUARD.
//
// It fails on the pre-change tree: `metricsRegistersInSource` there returns the
// file as NOT registering, so `metricsAreShipped` answers false for a package
// that mounts the endpoint.
func TestARegistrationThroughAConstantIsShipped(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"const", constRegistration},
		{"var", varRegistration},
	} {
		if !metricsRegistersInSource(t, tc.name+"_metrics.go", []byte(tc.src)) {
			t.Errorf("a /metrics registration through a package %s was counted as "+
				"NOT shipped. The roadmap's `metrics` item is then recorded as open "+
				"while the endpoint it describes answers requests, and the census "+
				"that exists to notice the work cannot see the work", tc.name)
		}
	}
}

// TestTheConstantFixStillRefusesProse is the COUNTER-ARM.
//
// The fix resolves identifiers, so it must be pinned against the failure the
// previous guards were written for: a constant that is never passed to a
// registration call.
func TestTheConstantFixStillRefusesProse(t *testing.T) {
	if metricsRegistersInSource(t, "notes.go", []byte(constNeverMounted)) {
		t.Error("a constant that is never passed to a registration call was counted " +
			"as a shipped endpoint -- the fix slid back to matching prose")
	}
	if metricsRegistersInSource(t, "other.go", []byte(constDifferentRoute)) {
		t.Error("a registration for a DIFFERENT route via a resolvable constant was " +
			"counted as a /metrics endpoint")
	}
}

// TestControlTheShippedTreeRegistersNothing pins that the roadmap item is
// honestly open on THIS tree, so the guard above is not describing a package
// that already ships the endpoint.
func TestControlTheShippedTreeRegistersNothing(t *testing.T) {
	root := repoRoot(t)
	got := metricsHandlersInSpore(t, root)
	if len(got) != 0 {
		t.Fatalf("this tree now registers /metrics in %v. That is the item being "+
			"DONE, not the census being wrong: strike `metrics` from the roadmap's "+
			"open list in the same commit rather than adjusting this arm", got)
	}
}

// TestControlThePreFixCensusIsBlindByValue drives the PRE-FIX predicate over the
// same source as the guard, so the guard measures a real change rather than a
// story about one.
//
// The pre-fix predicate is rebuilt from blob 6ef6e859 -- the shipped file before
// this change -- by evaluating it in a throwaway package. It is the real
// function text, not a paraphrase: a paraphrase would let the control pass
// against code that never existed.
func TestControlThePreFixCensusIsBlindByValue(t *testing.T) {
	root := repoRoot(t)
	blob := "6ef6e859ff447ae33da67de55938ced96d324762"
	out, err := exec.Command("git", "-C", root, "cat-file", "blob", blob).Output()
	if err != nil {
		t.Fatalf("read pre-fix blob %s: %v -- the control cannot run, so it cannot "+
			"report a verdict", blob, err)
	}
	src := string(out)
	if !strings.Contains(src, `if lit.Value == `+"`\"/metrics\"`") {
		t.Fatalf("pre-fix blob %s does not hold the literal-only match this control "+
			"exists to demonstrate; the control is pinned to the wrong blob", blob)
	}
	if strings.Contains(src, "packageStrings") {
		t.Fatalf("pre-fix blob %s already resolves identifiers, so it cannot be the "+
			"tree this guard measures a change against", blob)
	}

	// Drive the PRE-FIX predicate. Its body is extracted verbatim into a
	// temporary package so the control runs the shipped code rather than a copy
	// of it maintained by hand.
	dir := t.TempDir()
	pre := extractFunc(t, src, "metricsRegistersInSource")
	if pre == "" {
		t.Fatal("could not extract metricsRegistersInSource from the pre-fix blob; " +
			"the control reports no verdict rather than a false pass")
	}
	harness := `package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

` + pre + `

func TestPreFix(t *testing.T) {
	srcs := map[string]string{
		"const": ` + "`" + constRegistration + "`" + `,
		"var":   ` + "`" + varRegistration + "`" + `,
		"literal": ` + "`" + `package main
import "net/http"
func wire(mux *http.ServeMux) { mux.HandleFunc("/metrics", h) }
` + "`" + `,
	}
	got := map[string]bool{}
	for k, v := range srcs {
		got[k] = metricsRegistersInSource(t, k+".go", []byte(v))
	}
	t.Logf("PRE-FIX verdicts: const=%v var=%v literal=%v", got["const"], got["var"], got["literal"])
	if got["const"] || got["var"] {
		t.Fatalf("pre-fix predicate NOW sees a constant registration, so the guard "+
			"above measures nothing: %v", got)
	}
	if !got["literal"] {
		t.Fatal("the pre-fix predicate did not see a LITERAL registration either, so " +
			"this control is exercising a broken extraction rather than the defect")
	}
}
`
	if err := os.WriteFile(filepath.Join(dir, "prefix_control_test.go"), []byte(harness), 0o644); err != nil {
		t.Fatalf("write harness: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module prefixcontrol\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	cmd := exec.Command("go", "test", "./...", "-run", "TestPreFix", "-v")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	out2, err2 := cmd.CombinedOutput()
	t.Logf("pre-fix control run:\n%s", out2)
	if err2 != nil {
		t.Fatalf("the pre-fix control did not run to a verdict (%v). A control that "+
			"crashes reports no verdict, and an unrun control is not a control", err2)
	}
}

// extractFunc returns the source text of a top-level function by name.
func extractFunc(t *testing.T, src, name string) string {
	t.Helper()
	marker := "func " + name + "("
	i := strings.Index(src, marker)
	if i < 0 {
		return ""
	}
	// Walk braces from the function's opening brace to its matching close.
	j := strings.Index(src[i:], ") bool {")
	if j < 0 {
		return ""
	}
	start := i + j + len(") bool {")
	depth := 1
	k := start
	for k < len(src) && depth > 0 {
		switch src[k] {
		case '{':
			depth++
		case '}':
			depth--
		}
		k++
	}
	if depth != 0 {
		return ""
	}
	return src[i:k]
}
