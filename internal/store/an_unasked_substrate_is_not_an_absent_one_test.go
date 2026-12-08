// A SUBSTRATE THAT COULD NOT BE ASKED IS NOT A SUBSTRATE THAT SAID NO.
//
// `MultiStore.Availability` returned `map[string]bool` and set `false` for
// BOTH of these:
//
//	the substrate answered, and it does not hold the body   -> remedy: mirror it there again
//	the substrate did not answer at all                     -> remedy: bring it back, ask again
//
// One boolean, two populations, opposite remedies -- and the collapse reached
// an operator as a verdict about the ARCHIVE.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O, driving the real Availability over a
// three-substrate archive whose ONLY copy lived on the substrate that was down:
//
//	Availability = map[down:false good:false missing:false]
//	verified copies 0 | could not be asked 1 | asked and absent 2
//
// `spore archive check` then printed "UNRECOVERABLE: no substrate holds a valid
// copy." and exited 1. The bytes were on that disk the whole time. "how many
// copies exist" and "how many copies could I verify just now" are different
// questions, and an unreachable mirror must not be able to declare an intact
// archive lost.
//
// THIS FILE READS THE NEW SURFACE THROUGH REFLECTION, and the reason is not
// style. This package's negative controls run the whole package through
// `go test -overlay` with multistore.go replaced by a PINNED PRE-FIX BLOB, and
// every test file in the package is compiled in that run. A direct reference to
// `AvailabilityStates` or `SubstrateOK` therefore does not merely fail the
// control's assertion -- it stops the package COMPILING against the pre-fix
// tree, and a control that dies of a build error has measured nothing. The
// repository's own rule (internal/mailbox/log.go) states the same thing.
//
// Asking for the method instead means the pre-fix tree builds, the guard runs,
// finds no such method, and FAILS by value -- which is exactly what the control
// below requires.

package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	// preFixMultiStoreAvailabilitySHA is internal/store/multistore.go BEFORE
	// this change, pinned as a literal BLOB id. Never a revision expression:
	// `HEAD~1:path` would drift with every later commit and the control must
	// measure the same bytes forever.
	preFixMultiStoreAvailabilitySHA = "a0e287278a501d0ba0381f74d1f149d0428314de"

	// unaskedGuardName is the arm the overlay control re-runs. A `-run` that
	// matches nothing prints "no tests to run", exits 0, and would read as a
	// pass over an assertion that never executed.
	unaskedGuardName = "TestAnUnaskedSubstrateIsNotAnAbsentOne"
)

// statesOf reads MultiStore's four-state availability WITHOUT NAMING IT, so
// this file compiles against the pre-fix blob the overlay control swaps in.
//
// `ok` is false when the method is absent, which is the pre-fix tree. The
// caller must treat that as "the tree cannot tell these apart" rather than as
// an error, because that IS the defect.
func statesOf(ms *MultiStore, cid [32]byte) (map[string]string, bool) {
	method := reflect.ValueOf(ms).MethodByName("AvailabilityStates")
	if !method.IsValid() || method.Type().NumIn() != 1 || method.Type().NumOut() != 1 {
		return nil, false
	}
	in := reflect.ValueOf(cid)
	if method.Type().In(0) != in.Type() {
		return nil, false
	}
	out := method.Call([]reflect.Value{in})[0]
	if out.Kind() != reflect.Map {
		return nil, false
	}
	states := map[string]string{}
	for _, key := range out.MapKeys() {
		if key.Kind() != reflect.String {
			return nil, false
		}
		value := out.MapIndex(key)
		if value.Kind() != reflect.String {
			return nil, false
		}
		states[key.String()] = value.String()
	}
	return states, true
}

// unaskedFixture builds the shape the defect was measured on: three
// substrates, the archive's only copy on the one that is DOWN.
func unaskedFixture(t *testing.T) (*MultiStore, [32]byte, []byte) {
	t.Helper()
	good, down, missing := newStub("good"), newStub("down"), newStub("missing")
	ms, err := NewMultiStore(
		Substrate{Name: "good", Store: good},
		Substrate{Name: "down", Store: down},
		Substrate{Name: "missing", Store: missing},
	)
	if err != nil {
		t.Fatalf("NewMultiStore: %v", err)
	}
	data, cid := body(t, 128)
	if _, err := ms.PutWithReport(cid, data, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("put: %v", err)
	}
	// Move the ONLY copy onto the substrate that is about to go down.
	delete(good.bodies, cid)
	delete(missing.bodies, cid)
	down.getErr = errors.New(
		"dial tcp 203.0.113.9:443: connect: connection refused")
	return ms, cid, data
}

// ---------------------------------------------------------------- the guard

// TestAnUnaskedSubstrateIsNotAnAbsentOne is the guard the defect fails.
func TestAnUnaskedSubstrateIsNotAnAbsentOne(t *testing.T) {
	ms, cid, _ := unaskedFixture(t)

	// PREMISE, asserted first: the boolean surface must really collapse the
	// two states. If Availability already told them apart this arm would be
	// measuring nothing.
	avail := ms.Availability(cid)
	for name, ok := range avail {
		if ok {
			t.Fatalf("premise broken: substrate %q reported a verified copy, but "+
				"the fixture's only copy is on the unreachable substrate", name)
		}
	}
	if len(avail) != 3 {
		t.Fatalf("premise broken: %d substrate(s) reported, want 3: %v",
			len(avail), avail)
	}

	states, ok := statesOf(ms, cid)
	if !ok {
		t.Fatalf("the tree cannot say WHY a substrate failed, so an unreachable "+
			"mirror and an absent body are one value -- which is the defect this "+
			"guard is about: Availability=%v", avail)
	}

	// THE TWO POPULATIONS THE BOOLEAN MERGED.
	if got := states["down"]; got != "unasked" {
		t.Errorf("substrate `down` reported %q, want %q: it never answered, so "+
			"nothing is known about whether it holds the body", got, "unasked")
	}
	if got := states["missing"]; got != "missing" {
		t.Errorf("substrate `missing` reported %q, want %q: it ANSWERED that it "+
			"does not hold the body, which is a different fact with a different "+
			"remedy", got, "missing")
	}
	if states["down"] == states["missing"] {
		t.Errorf("an unasked substrate and an absent one report the same state "+
			"%q, which is the collapse this guard exists to prevent",
			states["down"])
	}

	// And the boolean is still exactly "verified", derived from the states so
	// the two surfaces cannot drift.
	for name, state := range states {
		want := state == "ok"
		if avail[name] != want {
			t.Errorf("Availability[%q]=%v disagrees with state %q: the boolean "+
				"must be true for exactly the verified copies", name, avail[name],
				state)
		}
	}
}

// TestAReachableSubstrateIsStillVerified is the NON-VACUITY half: a substrate
// that answers with the right bytes must still be counted, or the four states
// above could be satisfied by a reader that refuses everything.
func TestAReachableSubstrateIsStillVerified(t *testing.T) {
	good, missing := newStub("good"), newStub("missing")
	ms, err := NewMultiStore(
		Substrate{Name: "good", Store: good},
		Substrate{Name: "missing", Store: missing},
	)
	if err != nil {
		t.Fatalf("NewMultiStore: %v", err)
	}
	data, cid := body(t, 64)
	if _, err := ms.PutWithReport(cid, data, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("put: %v", err)
	}
	delete(missing.bodies, cid)

	states, ok := statesOf(ms, cid)
	if !ok {
		t.Fatalf("the tree does not publish the four states at all")
	}
	if states["good"] != "ok" {
		t.Errorf("a substrate serving bytes that hash to the CID reported %q, "+
			"want %q", states["good"], "ok")
	}
	if states["missing"] != "missing" {
		t.Errorf("answered-absent reported %q, want %q", states["missing"],
			"missing")
	}
}

// TestASubstrateServingTheWrongBytesIsItsOwnState keeps the fourth population
// apart from both absences: a purge is not a re-mirror.
func TestASubstrateServingTheWrongBytesIsItsOwnState(t *testing.T) {
	liar, missing := newStub("liar"), newStub("missing")
	liar.lie = true
	ms, err := NewMultiStore(
		Substrate{Name: "liar", Store: liar},
		Substrate{Name: "missing", Store: missing},
	)
	if err != nil {
		t.Fatalf("NewMultiStore: %v", err)
	}
	cid := sha256.Sum256([]byte("the body nobody holds"))
	// The stub only LIES when it believes it holds the CID: with an empty body
	// map it answers ErrNotFound, which is an honest absence and would make
	// this arm measure the wrong branch.
	liar.bodies[cid] = []byte("stale")
	states, ok := statesOf(ms, cid)
	if !ok {
		t.Fatalf("the tree does not publish the four states at all")
	}
	if states["liar"] != "mismatch" {
		t.Errorf("a substrate that served bytes not hashing to the CID reported "+
			"%q, want %q", states["liar"], "mismatch")
	}
	if states["missing"] != "missing" {
		t.Errorf("answered-absent reported %q, want %q", states["missing"],
			"missing")
	}
}

// An EXPIRED body is an ANSWERED absence, not an unasked substrate: the
// store said what happened to it.
func TestAnExpiredBodyIsAnAnsweredAbsence(t *testing.T) {
	ms, err := NewMultiStore(Substrate{Name: "exp", Store: &expiredStore{}})
	if err != nil {
		t.Fatalf("NewMultiStore: %v", err)
	}
	cid := sha256.Sum256([]byte("expired body"))
	states, ok := statesOf(ms, cid)
	if !ok {
		t.Fatalf("the tree does not publish the four states at all")
	}
	if states["exp"] != "missing" {
		t.Errorf("an EXPIRED body reported %q, want %q: the substrate answered "+
			"and said the body is past its deadline, which is a fact about the "+
			"archive rather than a substrate we could not ask", states["exp"],
			"missing")
	}
}

// ------------------------------------------------------------------ control

// TestTheUnaskedGuardFailsOnThePinnedPreFixTree is the NEGATIVE CONTROL, by
// value: the guard above must FAIL on multistore.go as it stood before this
// change.
func TestTheUnaskedGuardFailsOnThePinnedPreFixTree(t *testing.T) {
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}

	preFix, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixMultiStoreAvailabilitySHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v",
			preFixMultiStoreAvailabilitySHA, err)
	}
	source := string(preFix)
	// THE CONTROL'S SUBJECT MUST BE THE PRE-FIX TREE. If the pin ever names the
	// fixed file the control silently stops bounding anything.
	if strings.Contains(source, "AvailabilityStates") {
		t.Fatalf("the pinned blob %s already carries AvailabilityStates, so it "+
			"is not the pre-fix tree and this control measures nothing",
			preFixMultiStoreAvailabilitySHA[:12])
	}
	// POSITIVE CONTROL on the same reader: the blob IS this file and DOES carry
	// the surface under test, so the absence above is an absence of the FIX and
	// not a failed read.
	if !strings.Contains(source, "func (m *MultiStore) Availability(") {
		t.Fatalf("the pinned blob does not carry Availability, so it is not "+
			"multistore.go: %s", preFixMultiStoreAvailabilitySHA[:12])
	}
	// And it must genuinely carry the defect: every error mapped to false.
	if !strings.Contains(source, "out[s.Name] = false") {
		t.Fatalf("the pinned blob does not collapse a failed Get into false, so "+
			"the control proves nothing: %s",
			preFixMultiStoreAvailabilitySHA[:12])
	}

	work := t.TempDir()
	dest := filepath.Join(work, "multistore_pre.go")
	if err := os.WriteFile(dest, preFix, 0o600); err != nil {
		t.Fatalf("write pinned multistore.go: %v", err)
	}
	replace := map[string]string{
		filepath.Join(root, "internal", "store", "multistore.go"): dest,
	}
	blob, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/store/", "-count=1",
		"-run", "^"+unaskedGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	out := string(combined)

	if strings.Contains(out, "no tests to run") && runErr == nil {
		t.Fatalf("the overlay selected no test, so this control measured "+
			"nothing:\n%s", out)
	}
	if runErr == nil {
		t.Fatalf("the unasked-vs-absent guard PASSED on the pinned pre-fix "+
			"tree, so it does not bound the defect it names:\n%s", out)
	}
	// A build failure is not a control either: it would go red for a reason
	// unrelated to the defect.
	for _, broken := range []string{"[build failed]", "cannot find package",
		"syntax error"} {
		if strings.Contains(out, broken) {
			t.Fatalf("the control died of a build problem (%q), so it measured "+
				"nothing:\n%s", broken, out)
		}
	}
	// It must fail for the RIGHT reason: the guard could not find the surface,
	// which is what an unreachable mirror being read as an absent one means.
	if !strings.Contains(out, "cannot say WHY a substrate failed") {
		t.Fatalf("the guard went red on the pre-fix tree for an unexpected "+
			"reason; it must fail because the tree cannot tell the two states "+
			"apart:\n%s", out)
	}
}

// sortedKeys keeps the failure messages deterministic.
func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
