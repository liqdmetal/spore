package safehttp

// Every listener in spore is supposed to pass its -listen value through this
// package before serving. That rule was, until now, enforced only by prose:
// safehttp's own doc comment says "Every CLI command that calls
// ListenAndServe must route its -listen value through CheckBind before
// serving", and MENU-OF-SURFACES-style lists named the "still open" sites by
// hand.
//
// MEASURED 2026-11-28 at 325b4e43: the hand-kept list was STALE in both
// directions. It named three ungated listeners -- cmd/spore/doctorcmd.go:201,
// cmd/spore/main.go:490 and cmd/spore-peer/main.go:81 -- and two of those three
// now carry a gate (main.go:490 has CheckBind; the peer's caller has
// CheckUnauthenticatedBind). doctorcmd:201 is not a listener at all: it binds,
// immediately closes, and reports whether the port was free. Meanwhile a
// listener the list never mentioned, tools/sepoliastub/main.go:741, took its
// whole address from os.Args and bound it with no gate whatsoever.
//
// So a prose list of unsafe sites is the defect, not the cure: it goes stale in
// the direction that matters (a new ungated listener is added and nobody
// updates the list) and it cannot distinguish "gated" from "never looked". This
// test is the executed replacement. It walks the tree, finds every bind site,
// and REQUIRES each one to be classified. A new ungated listener fails here.
//
// What this test does NOT claim: that a classified site is safe. It claims only
// that somebody looked. The classification records which gate is present, and
// the gates themselves have their own tests.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// listenerSite is one place where the process can bind a socket.
type listenerSite struct {
	Path   string // slash-separated, repo-relative
	Line   int
	Func   string
	Class  string // gated | gated-inline | gated-peer | probe | allowlisted
	Reason string
}

var (
	// The three ways a listener gets created in this tree.
	listenerCall = regexp.MustCompile(`net\.Listen\(|ListenAndServe\(|ListenAndServeTLS\(`)
	funcDecl     = regexp.MustCompile(`^func (?:\([^)]*\) )?([A-Za-z0-9_]+)\s*\(`)
)

// ungatedListeners is the explicit allowlist of bind sites that carry no gate
// INSIDE their own body, each with the reason that is acceptable. An entry
// exists only where the gate is somewhere the body cannot show: at the call
// site of a primitive. Every entry must still be reachable, or this test fails
// as stale -- removing the gate or the primitive forces an allowlist update
// rather than silently passing.
//
// EMPTY, and that is the correct state. The last entry was
// "internal/peerstore/sporepeer.go::serve", exempted on the PROSE claim that
// both production callers gate before constructing the store. Nothing checked
// that claim, and the exemption blamed the callers for a socket the primitive
// opens itself: any third caller -- a harness, a new subcommand, a downstream
// user of the package -- got an unauthenticated network listener. MEASURED
// 2026-12-07 before the gate moved: NewSporePeerStore with Listen "0.0.0.0:0"
// bound "[::]:57086" and ":0" bound "[::]:57097", both network-reachable, with
// no error and no warning. The gate now lives in serve() itself, so this map
// has nothing left to excuse.
//
// It stays a map rather than being deleted: TestTheAllowlistHasNoStaleEntries
// walks it, and keeping the mechanism means a future primitive needs an argued
// entry instead of an inline exception. An empty allowlist is the goal, not a
// gap in the test.
var ungatedListeners = map[string]string{}

// classifySite decides which gate, if any, a function body carries.
func classifySite(body string) (class, reason string) {
	switch {
	case strings.Contains(body, "CheckUnauthenticatedBind"):
		return "gated-peer", "CheckUnauthenticatedBind: non-loopback refused without an explicit acknowledgement"
	case strings.Contains(body, "CheckBind"):
		return "gated", "CheckBind: non-loopback requires an auth token"
	case strings.Contains(body, "HostIsLoopback"), strings.Contains(body, "refusing to bind a non-loopback"):
		return "gated-inline", "refuses a non-loopback bind inline, without the shared helper"
	case isProbeBind(body):
		return "probe", "binds only to learn whether the address is available, then closes"
	}
	return "", ""
}

// isProbeBind reports whether a body binds a socket merely to test it.
//
// The first version of this rule was `strings.Contains(body, ".Close()") &&
// !strings.Contains(body, "Serve")`, and it misclassified
// internal/peerstore/sporepeer.go::serve as a probe: that function closes the
// listener on its ERROR path (`_ = ln.Close()` when the store is already
// shut) and then accepts on it. A function that accepts connections is a
// listener no matter what it closes on a failure path, so the carve-out has to
// name the accepting calls, not the absence of the word "Serve".
func isProbeBind(body string) bool {
	if !strings.Contains(body, ".Close()") {
		return false
	}
	for _, accepts := range []string{".Accept()", "Serve(", "ServeHTTP", "ServeTLS", "ListenAndServe"} {
		if strings.Contains(body, accepts) {
			return false
		}
	}
	return true
}

// censusListeners classifies every bind site under root. roots narrows the walk
// to the three subtrees that hold production code.
func censusListeners(t *testing.T, root string, roots []string) []listenerSite {
	t.Helper()
	var sites []listenerSite
	for _, sub := range roots {
		base := filepath.Join(root, sub)
		err := filepath.Walk(base, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") ||
				strings.HasSuffix(path, "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			lines := strings.Split(string(raw), "\n")
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			for i, line := range lines {
				if !listenerCall.MatchString(line) {
					continue
				}
				// Find the enclosing top-level function.
				name, start := "?", i
				for j := i; j >= 0; j-- {
					if m := funcDecl.FindStringSubmatch(lines[j]); m != nil {
						name, start = m[1], j
						break
					}
				}
				// gofmt puts a top-level func's closing brace in column 0.
				end := len(lines) - 1
				for j := start + 1; j < len(lines); j++ {
					if lines[j] == "}" {
						end = j
						break
					}
				}
				body := strings.Join(lines[start:end+1], "\n")
				class, reason := classifySite(body)
				if class == "" {
					key := rel + "::" + name
					if why, ok := ungatedListeners[key]; ok {
						class, reason = "allowlisted", why
					}
				}
				sites = append(sites, listenerSite{
					Path: rel, Line: i + 1, Func: name, Class: class, Reason: reason,
				})
			}
			return nil
		})
		if err != nil {
			t.Fatalf("census: walking %s: %v", sub, err)
		}
	}
	sort.Slice(sites, func(a, b int) bool {
		if sites[a].Path != sites[b].Path {
			return sites[a].Path < sites[b].Path
		}
		return sites[a].Line < sites[b].Line
	})
	return sites
}

// repoRoot is the tree this test lives in: internal/safehttp -> ../../
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("repo root: %v", err)
	}
	return root
}

// ------------------------------------------------------------------- GUARDS

func TestEveryListenerInTheTreeIsClassified(t *testing.T) {
	// GUARD. Pre-fix this names tools/sepoliastub/main.go::main, which bound
	// whatever os.Args carried with no gate at all.
	sites := censusListeners(t, repoRoot(t), []string{"cmd", "internal", "tools"})

	// Anti-vacuity: assert the READING before judging it. A walker that found
	// no files would pass every check below.
	if len(sites) < 10 {
		t.Fatalf("census found only %d bind site(s); the walker is broken, not the tree", len(sites))
	}

	var unclassified []string
	for _, s := range sites {
		if s.Class == "" {
			unclassified = append(unclassified,
				s.Path+":"+itoa(s.Line)+" in "+s.Func+"()")
		}
	}
	if len(unclassified) > 0 {
		t.Fatalf("%d listener(s) bind without a gate and without an allowlist entry:\n  %s\n"+
			"Either route -listen through safehttp.CheckBind / CheckUnauthenticatedBind, "+
			"or add an entry to ungatedListeners naming why the gate is elsewhere.",
			len(unclassified), strings.Join(unclassified, "\n  "))
	}
}

func TestTheAllowlistHasNoStaleEntries(t *testing.T) {
	// GUARD. An allowlist that outlives its reason silently widens the hole it
	// was meant to bound: once a primitive is gated, its entry must go.
	sites := censusListeners(t, repoRoot(t), []string{"cmd", "internal", "tools"})
	seen := map[string]bool{}
	for _, s := range sites {
		if s.Class == "allowlisted" {
			seen[s.Path+"::"+s.Func] = true
		}
	}
	var stale []string
	for key := range ungatedListeners {
		if !seen[key] {
			stale = append(stale, key)
		}
	}
	if len(stale) > 0 {
		sort.Strings(stale)
		t.Fatalf("allowlist entr(ies) no longer describe an ungated site -- remove or re-gate:\n  %s",
			strings.Join(stale, "\n  "))
	}
}

func TestAnUngatedListenerIsCaught(t *testing.T) {
	// GUARD. This is the arm that proves the census can fail. It builds a
	// throwaway tree holding one bare listener and one gated listener, and
	// requires the bare one to come back unclassified.
	dir := t.TempDir()
	write := func(rel, body string) {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("cmd/bad/main.go", `package main

import "net/http"

func serve() {
	http.ListenAndServe(":8080", nil)
}
`)
	write("cmd/good/main.go", `package main

import (
	"net/http"

	"github.com/liqdmetal/spore/internal/safehttp"
)

func serve(listen, token string) error {
	if err := safehttp.CheckBind(listen, token, "good"); err != nil {
		return err
	}
	return http.ListenAndServe(listen, nil)
}
`)

	sites := censusListeners(t, dir, []string{"cmd"})
	var bad, good int
	for _, s := range sites {
		switch s.Func {
		case "serve":
			if strings.Contains(s.Path, "bad") {
				if s.Class != "" {
					t.Fatalf("the ungated listener was classified as %q; the census cannot see an "+
						"ungated bind, so it bounds nothing", s.Class)
				}
				bad++
			} else {
				if s.Class != "gated" {
					t.Fatalf("the gated listener classified as %q, want gated", s.Class)
				}
				good++
			}
		}
	}
	if bad != 1 || good != 1 {
		t.Fatalf("census saw %d ungated and %d gated arms, want 1 and 1", bad, good)
	}
}

func TestTheCensusSeesEveryGateShape(t *testing.T) {
	// GUARD (anti-vacuity). If classifySite collapsed to returning "" for
	// everything, TestAnUngatedListenerIsCaught would still pass by accident on
	// the bad arm -- and the real tree would fail. If it collapsed to "gated",
	// the real tree would pass while bounding nothing. So the real tree must
	// show at least three DISTINCT classes.
	//
	// `allowlisted` is NOT required of the real tree any more, because the real
	// tree no longer has an ungated listener -- that is the fix, not a gap.
	// Demanding a hole exist so a class stays reachable would make the guard
	// argue for the defect. The allowlist path is proven below, over a fixture,
	// which is strictly stronger: it proves the mechanism still resolves a key
	// to the entry's stated reason without requiring production code to be
	// unguarded.
	sites := censusListeners(t, repoRoot(t), []string{"cmd", "internal", "tools"})
	classes := map[string]int{}
	for _, s := range sites {
		classes[s.Class]++
	}
	for _, want := range []string{"gated", "probe"} {
		if classes[want] == 0 {
			t.Fatalf("no site classified %q; the classifier is not discriminating (saw %v)",
				want, classes)
		}
	}
	distinct := 0
	for _, n := range classes {
		if n > 0 {
			distinct++
		}
	}
	if distinct < 3 {
		t.Fatalf("the real tree shows only %d distinct class(es) (%v); the classifier "+
			"is not discriminating", distinct, classes)
	}
}

func TestTheAllowlistPathStillResolvesAKeyToItsReason(t *testing.T) {
	// GUARD for the mechanism the now-empty allowlist uses. Retiring the last
	// entry must not quietly retire the path itself: a future primitive needs
	// this to work, and an empty map makes every other arm here vacuous on that
	// axis without saying so.
	dir := t.TempDir()
	full := filepath.Join(dir, "internal", "bare", "main.go")
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `package bare

import "net"

func serve(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	_ = ln
	for {
	}
}
`
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	saved := ungatedListeners
	ungatedListeners = map[string]string{
		"internal/bare/main.go::serve": "an argued reason that must survive into the report",
	}
	defer func() { ungatedListeners = saved }()

	sites := censusListeners(t, dir, []string{"internal"})
	if len(sites) == 0 {
		t.Fatal("the fixture produced no bind site; the walker is broken, not the tree")
	}
	for _, s := range sites {
		if s.Class != "allowlisted" {
			t.Fatalf("allowlisted site classified %q, want allowlisted", s.Class)
		}
		if s.Reason != "an argued reason that must survive into the report" {
			t.Fatalf("the entry's reason did not reach the site: %q", s.Reason)
		}
	}
}

// ----------------------------------------------------------------- CONTROLS
// These pass on both trees: they pin the classifier's rules, not the tree's
// state, so a future edit that loosens a rule is visible.

func TestControlProbeAndListenerAreDistinguished(t *testing.T) {
	// CONTROL. A bind-then-close is a port probe; a bind-then-serve is a
	// listener. Collapsing them either hides a listener or libels a probe.
	probe := "func check(addr string) {\n\tln, err := net.Listen(\"tcp\", addr)\n\tif err == nil {\n\t\tln.Close()\n\t\treturn\n\t}\n}"
	if class, _ := classifySite(probe); class != "probe" {
		t.Fatalf("bind-then-close classified %q, want probe", class)
	}
	server := "func run(addr string) error {\n\tln, err := net.Listen(\"tcp\", addr)\n\tif err != nil {\n\t\treturn err\n\t}\n\treturn serve(ln)\n}"
	if class, _ := classifySite(server); class != "" {
		t.Fatalf("bind-then-serve classified %q, want unclassified", class)
	}
}

func TestControlEachGateShapeIsRecognised(t *testing.T) {
	// CONTROL. The three gate spellings this tree actually uses.
	cases := map[string]string{
		"if err := safehttp.CheckBind(a, t, s); err != nil {\n\t\treturn err\n\t}":       "gated",
		"if err := safehttp.CheckUnauthenticatedBind(a, ok, s, f, h); err != nil {\n\t}": "gated-peer",
		"if !safehttp.HostIsLoopback(listen) {\n\t\treturn nil\n\t}":                     "gated-inline",
	}
	for body, want := range cases {
		if got, _ := classifySite(body); got != want {
			t.Fatalf("classifySite(%q) = %q, want %q", body, got, want)
		}
	}
}

func TestControlAnEmptyTreeIsNotAVacuousPass(t *testing.T) {
	// CONTROL. Real subtrees with no Go files yield zero sites, which is why
	// TestEveryListenerInTheTreeIsClassified asserts its parse count first.
	// This pins the reason that assert exists. The subtrees are created: an
	// absent directory makes the walk error rather than return nothing, and the
	// first draft of this control used a bare TempDir and failed on the missing
	// "cmd" -- the control was testing Walk, not the census.
	dir := t.TempDir()
	for _, sub := range []string{"cmd", "internal", "tools"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := censusListeners(t, dir, []string{"cmd", "internal", "tools"}); len(got) != 0 {
		t.Fatalf("an empty tree produced %d site(s)", len(got))
	}
}

// itoa avoids pulling strconv in for one call.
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
